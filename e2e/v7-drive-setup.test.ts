import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { v7Digest } from '#adapters/crypto/v7-credentials.ts';
import { createV7DriveSetup } from '#adapters/crypto/v7-drive-setup.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { openV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { createV7InstalledConsentStore } from '#adapters/crypto/v7-installed-consent-store.ts';
import { reviewV7InstalledDriveSetup, type V7MacosProvider } from '#adapters/crypto/v7-installed-role.ts';
import { readV7File, replaceV7Bytes, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7OAuthCheckpointStore, createV7OAuthWriter } from '#adapters/crypto/v7-oauth-writer.ts';
import {
  v7DriveSetupApprovalBytes, v7DriveSetupEffect, v7DriveSetupProofBytes, v7DriveSetupResult, v7DriveSetupResultBinding,
  type v7DriveSetupReview, v7DriveSetupSlotState,
} from '#core/contract/v7-drive-setup.ts';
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
const accessCanary = 'synthetic-drive-access';
const createdId = 'synthetic-created-file';
const unrelatedId = 'synthetic-existing-file';
const fixedSign = { dsaEncoding: 'ieee-p1363' } as const;
const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const digest = () => encode(randomBytes(32));
const preimage = (kind: string, referent: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, referent, body]);
const zeroSig = encode(Buffer.alloc(64));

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
const signDraft = (key: Key, body: Draft) => v7CanonicalBytes({ format: 7, kind: 'drive-setup-decision', body, signature: signature(key, v7DriveSetupApprovalBytes(body)) });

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
  const setupFile = join(setupDir, `drive-setup-${slot}.json`);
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
    const ports: SetupPorts = {
      checkpoint, readCurrent, create: (access, effect) => controls.use(access, effect),
      readOAuthHead: async (family) => {
        const checkpoint = await makeRefreshCheckpoint().readCurrent(family);
        return checkpoint.ok && checkpoint.value.body.phase.kind === 'current' ? checkpoint.value.body.head : undefined;
      },
      refresh: (head: V7OAuthHeadRef, requireCurrent, use) => value(createV7OAuthWriter(writerConfig, executorProvider, fence(), makeRefreshCheckpoint())).run(head, (ports) => {
        const exchange: V7GoogleRefreshOptions['exchange'] = async (candidate, binding, canDispatch) => {
          expect(binding).toEqual({ ...identity, audience: approved.audience, tokenEndpoint: desktop.tokenEndpoint });
          const clear = await ports.resolveRefresh(candidate);
          if (!clear) return { kind: 'ambiguous' };
          const sent = await ports.dispatch(candidate, () => {
            requireCurrent();
            if (!canDispatch()) return false;
            expect(Buffer.compare(clear, Buffer.from(refreshCanary))).toBe(0);
            counts.refresh += 1;
            return true;
          });
          if (!sent) return { kind: 'ambiguous' };
          state.beforeRefreshReply();
          if (state.refreshReply() === 'ambiguous') return { kind: 'ambiguous' };
          return { kind: 'replacement', refresh: Buffer.from('synthetic-rotated-refresh'), access: Buffer.from(accessCanary), validForMs: 20_000 };
        };
        return createV7GoogleRefresh({ ...ports, generation, approved, ownerKey: owner.signing.publicKey, writerKey: executor.signing.publicKey, exchange,
          recipients: { executorKid: executor.recipient.pin.kid, recoveryKid: recovery.pin.kid } });
      }, use),
    };
    const runtime = (overrides = {}, portOverrides: Partial<SetupPorts> = {}) => createV7DriveSetup({ ...config, ...overrides }, { ...ports, ...portOverrides });
    const draft = (patch: Partial<Draft> = {}): Draft => ({ pins, effect: v7DriveSetupEffect, nonce: digest(), issuedAt: state.now,
      expiresAt: state.now + 10_000, ...patch });
    const approve = async (request = draft()) => value(await reviewV7InstalledDriveSetup(v7CanonicalBytes(request), ownerProvider, readCurrent));
    const dispatch = (approval: unknown) => value(runtime()).run(approval);
    return { config, ports, pins, head, runtime, draft, approve, dispatch, makeRefreshCheckpoint, approved };
  }
  const first = await consent();
  return { ...first, state, install, counts, reads, controls, checkpoint, setupDir, setupFile, retainedFile, slot, readCurrent, ownerProvider, consent };
}

function scenario(name: string, run: (f: Awaited<ReturnType<typeof fixture>>) => Promise<void>) {
  it(name, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'v7-drive-setup-'));
    try {
      await run(await fixture(directory));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
}

const refused = { ok: false, error: 'refused' };
const rejected = { ok: false, error: { code: 'approval_invalid', message: 'Drive setup decision refused' } };
const uncertain = { ok: false, error: { code: 'uncertain_outcome', message: 'Drive setup slot cannot confirm the outcome' } };

function noProvider(counts: { refresh: number; create: number }) {
  expect([counts.refresh, counts.create]).toEqual([0, 0]);
}

function withoutCanaries(wire: string) {
  for (const canary of [createdId, unrelatedId, refreshCanary, accessCanary, 'synthetic-rotated-refresh']) expect(wire).not.toContain(canary);
}

describe('Z21A owner-only Drive setup — synthetic synchronous fixture; async transport and fresh-config live Google are not qualified', () => {
  scenario('signs the reviewed bytes, rotates OAuth material and creates once; only the owner can open the same result after a restart', async (f) => {
    const draft = f.draft();
    f.state.confirm = (request) => { expect(request).toEqual(v7DriveSetupApprovalBytes(draft)); return true; };
    const approval = await f.approve(draft);
    expect(f.install.signedInputs.at(-1)).toEqual(v7DriveSetupApprovalBytes(draft));
    const result = value(await f.dispatch(approval));
    const approvalId = hash(v7DriveSetupApprovalBytes(draft));
    const binding = v7DriveSetupResultBinding(f.slot, approvalId, draft.pins.owner.result.kid);
    const clear = await openV7DataKey(f.install.owner.recipient, binding.info, binding.aad, result);
    expect(v7DriveSetupResult.parse(JSON.parse(Buffer.from(clear ?? []).toString()))).toEqual({ id: createdId });
    clear?.fill(0);
    expect(await openV7DataKey(f.install.executor.recipient, binding.info, binding.aad, result)).toBeUndefined();
    expect(await openV7DataKey(f.install.owner.recipient, binding.info, v7CanonicalBytes([]), result)).toBeUndefined();
    const rotated = value(await f.makeRefreshCheckpoint().readCurrent({ tenantId: f.head.tenantId, familyId: f.head.familyId }));
    expect(rotated.body.head).toMatchObject({ generationDigest: f.head.generationDigest, revision: 2 });
    expect(rotated.body.head.headDigest).not.toBe(f.head.headDigest);
    expect(value(await f.dispatch(approval))).toEqual(result);
    const replay = value(f.runtime({}, { readOAuthHead: () => Promise.reject(new Error('Replay must not read the refresh head')) }));
    expect(value(await replay.run(approval))).toEqual(result);
    expect(await f.dispatch(signDraft(f.install.owner.signing, { ...draft, nonce: digest() }))).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 1 });
    expect(new Set(f.reads).size).toBe(f.reads.length);
    withoutCanaries(JSON.stringify(result));
    for (const file of [f.setupFile, f.retainedFile]) withoutCanaries((await readFile(file)).toString());
  });

  scenario('native review refuses other roles, altered effects and substituted independently current pins; decline signs no decision', async (f) => {
    const draft = f.draft();
    const review = (body: unknown, provider = f.ownerProvider) => reviewV7InstalledDriveSetup(v7CanonicalBytes(body), provider, f.readCurrent);
    for (const role of [agentRole, executorRole]) expect(await review(draft, f.install.install(role))).toEqual(refused);
    expect(await reviewV7InstalledDriveSetup('not canonical bytes', f.ownerProvider, f.readCurrent)).toEqual(refused);
    for (const patch of [{ fields: 'id' }, { parent: unrelatedId }, { target: unrelatedId }, { scope: 'https://www.googleapis.com/auth/drive' },
      { name: 'custom.txt' }, { utf8: 'custom-content' }, { mimeType: 'application/json' }, { operation: 'files.update' }]) {
      expect(await review({ ...draft, effect: { ...draft.effect, ...patch } })).toEqual(refused);
    }
    for (const patch of [{ owner: { ...f.pins.owner, result: f.install.executor.recipient.pin } },
      { executor: { ...f.pins.executor, installationId: randomUUID() } }, { poolId: randomUUID() }]) {
      f.controls.pins = () => ({ ...f.pins, ...patch });
      expect(await review({ ...draft, pins: { ...f.pins, ...patch } })).toEqual(refused);
    }
    for (const patch of [{ accountSubject: 'substituted' }, { generationId: randomUUID() }, { config: { ...f.pins.config, clientId: 'other-client' } }]) {
      expect(await review({ ...draft, pins: { ...f.pins, ...patch } })).toEqual(refused);
    }
    f.controls.pins = () => f.pins;
    expect(await review({ ...draft, issuedAt: start + 1 })).toEqual(refused);
    expect(await review({ ...draft, expiresAt: start + 60_001 })).toEqual(refused);
    f.state.confirm = () => false;
    expect(await review(draft)).toEqual({ ok: false, error: 'stopped' });
    f.state.confirm = () => { f.state.now = draft.expiresAt; return true; };
    expect(await review(draft)).toEqual(refused);
    const domain = Buffer.from(v7DriveSetupApprovalBytes(draft)).toString();
    expect(f.install.signedInputs.map((bytes) => Buffer.from(bytes).toString())).not.toContain(domain);
    noProvider(f.counts);
  });

  scenario('executor rejects invalid signatures, account, config, generation, result key and refresh head without making a reservation', async (f) => {
    const draft = f.draft();
    const approval = await f.approve(draft);
    const signed = (patch: Partial<Draft['pins']>) => signDraft(f.install.owner.signing, { ...draft, pins: { ...f.pins, ...patch } });
    const fakeKey = makeKey();
    const invalidSpki = encode(Buffer.alloc(91));
    const rejectedApprovals = ['not bytes', new Uint8Array(), signDraft(fakeKey, draft), signed({ accountSubject: 'other-subject' }),
      signed({ config: { ...f.pins.config, clientId: 'other-client' } }), signed({ generationId: randomUUID() }),
      signed({ owner: { ...f.pins.owner, result: { ...f.pins.owner.result, spki: invalidSpki } } }),
      signed({ owner: { ...f.pins.owner, result: { ...f.pins.owner.result, kid: digest() } } }),
      signed({ owner: { ...f.pins.owner, result: f.install.executor.recipient.pin } })];
    for (const bad of rejectedApprovals) expect(await f.dispatch(bad)).toEqual(rejected);
    for (const bad of [null, { ...f.head, generationDigest: digest() }]) {
      const runtime = value(f.runtime({}, { readOAuthHead: () => Promise.resolve(bad) }));
      expect(await runtime.run(approval)).toEqual(rejected);
    }
    expect(f.runtime({ directory: 'relative/path' })).toEqual(rejected);
    expect(f.runtime({ generation: new Uint8Array() })).toEqual(rejected);
    expect(f.runtime({ generation: v7CanonicalBytes(value(await f.makeRefreshCheckpoint().readCurrent({ tenantId: f.head.tenantId, familyId: f.head.familyId }))) })).toEqual(rejected);
    expect(f.runtime({ owner: invalidSpki })).toEqual(rejected);
    expect(f.runtime({ independent: invalidSpki })).toEqual(rejected);
    expect(f.runtime({ owner: fakeKey.pin.spki })).toEqual(rejected);
    expect(f.runtime({ independent: f.install.owner.signing.pin.spki })).toEqual(rejected);
    const original = value(parseV7OAuthRecord(f.config.generation));
    if (original.kind !== 'oauth-generation') throw new Error('Expected generation');
    for (const patch of [{ scopes: ['https://www.googleapis.com/auth/drive'] }, { ownerKid: digest() }]) {
      const changed = { ...original, body: { ...original.body, ...patch } };
      expect(f.runtime({ generation: v7CanonicalBytes({ ...changed, signature: signature(f.install.owner.signing, v7OAuthSigningBytes(changed)) }) })).toEqual(rejected);
    }
    f.controls.pins = () => ({ ...f.pins, executor: { ...f.pins.executor, installationId: randomUUID() } });
    expect(await f.dispatch(approval)).toEqual(rejected);
    f.controls.pins = () => f.pins;
    f.state.now = draft.expiresAt;
    expect(await f.dispatch(approval)).toEqual(rejected);
    expect(await readdir(f.setupDir)).not.toContain(f.setupFile.split('/').at(-1));
    noProvider(f.counts);
  });

  scenario('lost acknowledgment of pending consumes the slot before refresh and survives restart and new consent', async (f) => {
    const old = await f.approve();
    f.state.advanceAck = (phase) => phase !== 'pending';
    expect(await f.dispatch(old)).toEqual(uncertain);
    f.state.advanceAck = () => true;
    expect(await f.dispatch(old)).toEqual(uncertain);
    const renewed = await f.consent();
    expect(renewed.head.generationId).not.toBe(f.head.generationId);
    expect(await renewed.dispatch(await renewed.approve())).toEqual(uncertain);
    await unlink(f.setupFile);
    expect(await renewed.dispatch(await renewed.approve())).toEqual(uncertain);
    expect(f.counts.consent).toBe(2);
    noProvider(f.counts);
  });

  scenario('a slot acknowledging CAS without an authenticated read-back sends no refresh or create', async (f) => {
    const approval = await f.approve();
    f.state.afterAdvance = () => { f.state.proof = (proof) => ({ ...proof, challenge: digest() }); };
    expect(await f.dispatch(approval)).toEqual(uncertain);
    f.state.proof = (proof) => proof;
    expect(await f.dispatch(approval)).toEqual(uncertain);
    noProvider(f.counts);
  });

  scenario('one actual access borrow cannot invoke the fixture twice', async (f) => {
    const approval = await f.approve();
    const runtime = value(f.runtime({}, { refresh: (head, check, use) => f.ports.refresh(head, check, (access) => {
      use(access);
      expect(() => { use(access); }).toThrow('Drive setup access is single-use');
      return undefined;
    }) }));
    expect((await runtime.run(approval)).ok).toBe(true);
    expect(f.counts.create).toBe(1);
  });

  scenario('lost acknowledgment after confirming the create returns uncertainty then only the already sealed outcome', async (f) => {
    const approval = await f.approve();
    f.state.advanceAck = (kind) => kind !== 'confirmed';
    expect(await f.dispatch(approval)).toEqual(uncertain);
    const result = value(await f.dispatch(approval));
    expect(value(await f.dispatch(approval))).toEqual(result);
    await writeFile(f.retainedFile, v7CanonicalBytes({ kind: 'empty' }));
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 1 });
  });

  scenario('concurrent retries observe the same confirmed projection without a second create', async (f) => {
    const approval = await f.approve();
    let release = () => {};
    let entered = () => {};
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const started = new Promise<void>((resolve) => { entered = resolve; });
    const slow = value(f.runtime({}, { refresh: async (...args) => { entered(); await pending; return f.ports.refresh(...args); } }));
    const first = slow.run(approval);
    await started;
    const retry = f.dispatch(approval);
    release();
    const confirmed = value(await first);
    const duplicate = await retry;
    if (duplicate.ok) expect(duplicate.value).toEqual(confirmed);
    else expect(duplicate).toEqual(uncertain);
    expect(value(await f.dispatch(approval))).toEqual(confirmed);
    expect(f.counts.create).toBe(1);
  });

  scenario('provider may have created the file before throwing; no raw provider error, no recreation after restart', async (f) => {
    const approval = await f.approve();
    f.state.beforeCreate = () => { throw new Error(`${createdId} ${accessCanary}`); };
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 1 });
    withoutCanaries((await readFile(f.setupFile)).toString());
  });

  scenario('an ambiguous refresh keeps the setup slot pending even though no file was created', async (f) => {
    const approval = await f.approve();
    f.state.refreshReply = () => 'ambiguous';
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 0 });
  });

  scenario('expiry after reservation but before refresh stops all provider I/O', async (f) => {
    const draft = f.draft();
    const approval = await f.approve(draft);
    f.state.afterAdvance = () => { f.state.now = draft.expiresAt; };
    expect(await f.dispatch(approval)).toEqual(uncertain);
    noProvider(f.counts);
  });

  scenario('decision and deadline are checked again at the actual create boundary and fail closed', async (f) => {
    const draft = f.draft();
    const approval = await f.approve(draft);
    f.state.beforeRefreshReply = () => { f.state.now = draft.expiresAt; };
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 0 });
  });

  scenario('pins replaced after actual refresh dispatch cannot authorize the subsequent create', async (f) => {
    const approval = await f.approve();
    f.state.beforeRefreshReply = () => { f.controls.pins = () => ({ ...f.pins, generationId: randomUUID() }); };
    expect(await f.dispatch(approval)).toEqual(uncertain);
    expect(f.counts).toEqual({ consent: 1, refresh: 1, create: 0 });
  });

  scenario('retained slot proof must be current, signed, and specific to the setup slot', async (f) => {
    const approval = await f.approve();
    const proofs: (typeof f.state)['proof'][] = [() => null, (proof) => ({ ...proof, slot: digest() }),
      (proof) => ({ ...proof, challenge: digest() }), (proof) => ({ ...proof, signature: zeroSig })];
    for (const proof of proofs) {
      f.state.proof = proof;
      expect(await f.dispatch(approval)).toEqual(uncertain);
    }
    f.state.proof = (proof) => proof;
    await writeFile(f.setupFile, 'malformed local state', { mode: 0o600 });
    expect(await f.dispatch(approval)).toEqual(uncertain);
    await writeFile(f.setupFile, v7CanonicalBytes({ slot: digest(), state: { kind: 'empty' } }));
    expect(await f.dispatch(approval)).toEqual(uncertain);
    await unlink(f.setupFile);
    await unlink(f.retainedFile);
    expect(await f.dispatch(approval)).toEqual(uncertain);
    await symlink('/nonexistent', f.setupFile);
    expect(await f.dispatch(approval)).toEqual(uncertain);
    noProvider(f.counts);
  });
});
