import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createV7AuthorityFence, type V7AuthorityFencePorts, type V7CurrentWriterLease } from '#adapters/crypto/v7-fence-restore.ts';
import { openV7DataKey, sealV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { type SecureEnclaveProvider } from '#adapters/crypto/v7-key-store/macos/backend.ts';
import { isV7FileError, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import type { V7OAuthCheckpointStore } from '#adapters/crypto/v7-oauth-checkpoint.ts';
import { createV7OAuthCheckpointStore, createV7OAuthWriter } from '#adapters/crypto/v7-oauth-writer.ts';
import type { V7OAuthMaterialWriter } from '../apps/executor/src/oauth-v7/material-writer.ts';
import { createV7GoogleRefresh, type V7GoogleRefreshOptions } from '../apps/executor/src/oauth-v7/refresh.ts';
import {
  parseV7OAuthRecord, v7OAuthDigestBytes, v7OAuthMaterialAad, v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes,
  type V7OAuthCheckpoint, type V7OAuthGeneration, type V7OAuthGenerationAuthority, type V7OAuthHeadRef, type V7OAuthRecord,
  type V7OAuthRefreshLease,
} from '#core/contract/v7-oauth.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { ok, type Result } from '#core/domain/result.ts';

const start = 1_000_000;
const initialSecret = 'synthetic-initial-refresh';
const rotatedSecret = 'synthetic-replacement-refresh';
const accessSecret = 'synthetic-access-token';
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = () => randomBytes(32).toString('base64url');
const required = <T>(value: T | undefined): T => {
  if (value === undefined) throw new Error('Missing fixture value');
  return value;
};
const value = <T>(result: Result<T, unknown>): T => {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
};
const keypair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const kid = hash(der);
  return { privateKey, publicKey, spki: der.toString('base64url'), kid, id: `${randomUUID()}.${kid}` };
};
const signature = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signed = <T extends V7OAuthRecord>(record: T, key: KeyObject): T => ({ ...record,
  signature: signature(key, v7OAuthSigningBytes(record)).toString('base64url') });
const headFor = (record: Exclude<V7OAuthRecord, V7OAuthCheckpoint>) => v7OAuthMaterialHead(record, hash(v7OAuthDigestBytes(record)));
const json = (wire: Uint8Array): unknown => JSON.parse(Buffer.from(wire).toString('utf8'));
const checkpointSigningBody = z.tuple([z.string(), z.string(), z.string(), z.object({ phase: z.object({ kind: z.string() }) })]);
const signingPhase = (bytes: Uint8Array) => checkpointSigningBody.parse(json(bytes))[3].phase.kind;
const onDisk = (file: string) => readFile(file).catch((error: unknown) => {
  if (isV7FileError(error, 'ENOENT')) return undefined;
  throw error;
});
const fail = { ok: false, error: 'suspended' } as const;
const invalid = { ok: false, error: 'invalid' } as const;
const wrongCurrent = { ok: false, error: 'conflict' } as const;
const current = { kind: 'current' } as const;
const ambiguous = { kind: 'ambiguous' } as const;
const gate = () => {
  let notify = () => {};
  const wait = new Promise<void>((resolve) => { notify = resolve; });
  return { wait, notify };
};

type Head = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
type Writer = Extract<ReturnType<typeof createV7OAuthWriter>, { ok: true }>['value'];
type Scoped = Parameters<Parameters<Writer['run']>[1]>[0];
type NativeRequest = Parameters<SecureEnclaveProvider['perform']>[0];
type Pair = ReturnType<typeof keypair>;
type RunHooks = {
  scope?: (ports: Scoped) => void;
  beforeOpen?: (ports: Scoped, lease: V7OAuthRefreshLease) => void | Promise<void>;
  beforeDispatch?: (ports: Scoped, lease: V7OAuthRefreshLease) => void | Promise<void>;
  afterDispatch?: () => void | Promise<void>;
  beforeUse?: () => void | Promise<void>;
  use?: () => void;
  reply?: 'replacement' | 'access-only' | 'invalid-grant' | 'ambiguous';
  validForMs?: number;
};

const fixture = async (directory: string) => {
  const seat = join(directory, 'executor');
  const checkpoints = join(directory, 'independent-custody');
  const lock = join(directory, 'pool-authority');
  const ownerCopy = join(directory, 'owner-current');
  const observerCopy = join(directory, 'offline-current');
  const restored = join(directory, 'restored-executor');
  for (const dir of [seat, checkpoints, lock, ownerCopy, observerCopy, restored]) await mkdir(dir, { mode: 0o700 });
  const paths = { material: join(seat, 'oauth-material.json'), checkpoint: join(checkpoints, 'oauth-checkpoint.json'),
    owner: join(ownerCopy, 'head'), independent: join(observerCopy, 'head'), local: join(seat, 'head'), rest: join(restored, 'head') };
  const keys = { owner: keypair(), writer: keypair(), checkpoint: keypair(), recovery: keypair(), recipient: keypair(),
    observer: keypair(), executor: keypair(), replacementWriter: keypair(), replacementExecutor: keypair(), agent: keypair() };
  const scope = { installation: randomUUID(), rootGeneration: 1, pool: randomUUID() };
  const family = { tenantId: randomUUID(), familyId: randomUUID() };
  const nativeBinding = (uid: number) => ({ installationId: scope.installation, deviceId: randomUUID(), uid, accessGroup: 'TEST.Ztab' });
  const writerDomain = { directory: seat, binding: nativeBinding(501), principal: randomUUID(), storageDomain: randomUUID() };
  const checkpointDomain = { directory: checkpoints, binding: nativeBinding(502), principal: randomUUID(), storageDomain: randomUUID() };
  const writer = { executorId: writerDomain.principal, signingKid: keys.writer.kid, epoch: 1 };
  const roles = { executor: keys.executor.spki, writer: keys.writer.spki };
  const replacementRoles = { executor: keys.replacementExecutor.spki, writer: keys.replacementWriter.spki };
  const approved: V7OAuthGenerationAuthority = { ...family, generationId: randomUUID(), provider: 'google', poolId: scope.pool,
    issuer: 'https://accounts.google.com', tokenEndpoint: 'https://oauth2.googleapis.com/token', clientId: 'fixture-client',
    accountSubject: 'fixture-account', scopes: ['drive.fixture.read'], audience: opaque(), ownerKid: keys.owner.kid, writer };
  const recipients = { executorKid: keys.recipient.kid, recoveryKid: keys.recovery.kid };
  const generation: V7OAuthGeneration = { format: 7, kind: 'oauth-generation', signature: '', body: { ...approved, revision: 1, priorDigest: null,
    material: { nonce: '', sealedValue: '', recipients: [
      { purpose: 'executor-recipient', kid: recipients.executorKid, enc: '', wrappedKey: '' },
      { purpose: 'recovery-recipient', kid: recipients.recoveryKid, enc: '', wrappedKey: '' },
    ] } } };
  const aad = v7OAuthMaterialAad(generation);
  const key = randomBytes(32);
  try {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const [executor, recovery] = generation.body.material.recipients;
    generation.body.material = { nonce: nonce.toString('base64url'),
      sealedValue: Buffer.concat([cipher.update(initialSecret), cipher.final(), cipher.getAuthTag()]).toString('base64url'),
      recipients: [{ ...executor, ...await sealV7DataKey(keys.recipient.publicKey, v7OAuthRecipientInfo(generation, executor.kid), aad, key) },
        { ...recovery, ...await sealV7DataKey(keys.recovery.publicKey, v7OAuthRecipientInfo(generation, recovery.kid), aad, key) }] };
  } finally {
    key.fill(0);
  }
  const root = signed(generation, keys.owner.privateKey);
  const generationWire = v7CanonicalBytes(root);
  const genesis = headFor(root);
  await writeV7BytesExclusive(paths.material, generationWire);
  const state = {
    time: start, principal: true, stopped: false, active: true, observed: true, opened: false,
    native: (request: NativeRequest): void | Promise<void> => { expect(request.scope.tenantId).toBe(family.tenantId); },
    sign: (pair: Pair, request: Extract<NativeRequest, { operation: 'sign' }>) => signature(pair.privateKey, request.bytes),
    beforeObserved: (): void => {},
    ownership: (): void | Promise<void> => {},
    clock: (): unknown => state.time,
    confirmClock: (): unknown => true,
  };
  const transfers: Uint8Array[] = [];
  const calls: NativeRequest['operation'][] = [];
  const native = (domain: typeof writerDomain, entries: Map<string, Pair>): SecureEnclaveProvider => ({
    perform: async (request) => {
      calls.push(request.operation);
      expect(request.binding).toEqual(domain.binding);
      expect(request.scope.tenantId).toBe(family.tenantId);
      await state.native(request);
      const pair = request.operation === 'create' ? undefined : entries.get(request.id);
      if (!pair) return { ok: false, error: 'lost_handle' };
      if (request.operation === 'describe') return ok({ id: pair.id, binding: domain.binding, scope: request.scope,
        kid: pair.kid, spki: pair.spki, provenance: 'secure-enclave' });
      if (request.operation === 'sign') return ok(state.sign(pair, request));
      if (request.operation !== 'open') return { ok: false, error: 'operation_refused' };
      const { enc, wrappedKey, info, aad } = request.input;
      const opened = required(await openV7DataKey({ key: pair.privateKey, publicKey: pair.publicKey }, info, aad,
        { enc: Buffer.from(enc).toString('base64url'), wrappedKey: Buffer.from(wrappedKey).toString('base64url') }));
      transfers.push(opened);
      return ok(opened);
    },
  });
  const checkpointPins = { ...checkpointDomain, genesis, signer: keys.checkpoint.spki, signingHandle: keys.checkpoint.id };
  const ownerProvider = native(checkpointDomain, new Map([[keys.checkpoint.id, keys.checkpoint]]));
  const writerProvider = native(writerDomain, new Map([[keys.writer.id, keys.writer], [keys.recipient.id, keys.recipient]]));
  const confirmOwner: Parameters<typeof createV7OAuthCheckpointStore>[2] = async (identity) => {
    expect(identity).toEqual(checkpointDomain);
    await state.ownership();
    return state.principal;
  };
  const makeStore = (overrides = {}) => createV7OAuthCheckpointStore({ ...checkpointPins, ...overrides }, ownerProvider, confirmOwner);
  const checkpoint = (head: V7OAuthHeadRef = genesis, phase: V7OAuthCheckpoint['body']['phase'] = current, pair = keys.checkpoint) =>
    signed({ format: 7, kind: 'oauth-checkpoint', body: { head, phase }, signature: '' }, pair.privateKey);
  const store: V7OAuthCheckpointStore = value(makeStore());
  const installed = checkpoint();
  value(await store.compareAndSwap(null, installed));
  const initialCheckpoint = v7CanonicalBytes(installed);
  const lease = (time = start, duration = 60_000) => ({ issuedAt: time, expiresAt: time + duration,
    credentialExpiresAt: time + duration, certificateExpiresAt: time + duration, policyExpiresAt: time + duration,
    drainMs: 1, agent: keys.agent.spki, grant: opaque() });
  const authorityHead: Head = { sequence: 1, previous: null, clockFloor: start, roles, scope, epoch: writer.epoch,
    policy: opaque(), namespace: opaque(), retireAfter: start + 60_001, lease: lease(), retiredKeys: [], jobs: [], receipts: [],
    journal: { watermark: 0, spent: 0, digest: opaque() }, restore: null };
  const authoritySignature = (kind: string, body: unknown, key: KeyObject) =>
    signature(key, v7CanonicalBytes([v7Protocol, kind, scope.installation, body])).toString('base64url');
  const authorityWire = (head: unknown, signing = keys.writer.privateKey) => v7CanonicalBytes({ format: 7, kind: 'authority-head', body: head,
    signature: authoritySignature('authority-head', head, keys.owner.privateKey), writerSignature: authoritySignature('authority-head', head, signing) });
  const authorityId = (wire: Uint8Array) => hash(v7CanonicalBytes([v7Protocol, 'authority-head', z.object({ body: z.unknown() }).parse(json(wire)).body]));
  const publishAuthority = async (wire: Uint8Array, local = paths.local) => {
    for (const file of [paths.owner, paths.independent, local]) await writeFile(file, wire, { mode: 0o600 });
  };
  const initialAuthority = authorityWire(authorityHead);
  await publishAuthority(initialAuthority);
  const observations: string[] = [];
  const observeAuthority = async (path: string, source: 'owner' | 'independent', nonce: string, key: KeyObject) => {
    state.beforeObserved();
    observations.push(nonce);
    const signed = await onDisk(path);
    if (!signed || !state.observed) return undefined;
    return { signed, signature: authoritySignature(`authority-observed-${source}`, { nonce, scope, checkpoint: authorityId(signed) }, key) };
  };
  const makeFence = (local = paths.local, localRoles = roles, signing = keys.writer.privateKey) => {
    const seatPath = local === paths.local ? seat : restored;
    const clockFile = join(seatPath, 'clock');
    const ports: V7AuthorityFencePorts = {
      withExclusivePoolAuthority: (task) => withV7Lock(lock, task),
      readLocalCheckpoint: () => onDisk(local),
      readOwnerAuthenticatedLatest: (nonce) => observeAuthority(paths.owner, 'owner', nonce, keys.owner.privateKey),
      readIndependentOwnerCopy: (nonce) => observeAuthority(paths.independent, 'independent', nonce, keys.observer.privateKey),
      confirmActiveRoleSeat: (target) => Promise.resolve(state.active && (target.roles.writer === keys.writer.spki ? !state.stopped : state.opened)),
      trustedNow: () => state.clock(),
      readDurableClockFloor: async () => {
        const wire = await onDisk(clockFile);
        return wire ? json(wire) : 0;
      },
      raiseDurableClockFloor: async (floor) => {
        if (state.confirmClock() !== true) return false;
        return (await writeV7File(seatPath, 'clock', floor)).ok;
      },
      signExactSuccessor: (proposal) => Promise.resolve(authorityWire(json(proposal), signing)),
      compareAndSwapDurableCheckpoints: async ({ signed }) => { await publishAuthority(signed, local); return true; },
      stopRolesDirectly: (target) => {
        state.stopped = true;
        return Promise.resolve({ ...target, executorStopped: true, writerStopped: true, inFlightDrained: true });
      },
      runBoundedApprovedEffect: () => Promise.resolve(undefined),
      readStoredSealedReceipt: () => Promise.resolve(undefined),
      restore: {
        confirmCleanIsolatedSeat: () => Promise.resolve({ clean: true, isolated: true, ingressOff: true, workersOff: true }),
        authenticateOfflineMaterials: (expected) => Promise.resolve({ ...expected, kitSource: 'offline-kit', backupSource: 'separate-customer-backup',
          archiveSource: 'customer-ciphertext-archive' }),
        stageWithoutIngressOrWorkers: ({ expected, successor }) => Promise.resolve({ checkpoint: authorityId(authorityWire(successor, signing)),
          inventory: expected.inventory, ciphertext: expected.ciphertext, isolated: true, ingressOff: true, workersOff: true, pendingInvalidated: true }),
        openOnlyAtCheckpoint: () => { state.opened = true; return Promise.resolve(true); },
      },
    };
    return value(createV7AuthorityFence({ scope, localRoles, owner: keys.owner.spki, independent: keys.observer.spki }, ports));
  };
  const fence = makeFence();
  const cleanFence = makeFence(paths.rest, replacementRoles, keys.replacementWriter.privateKey);
  const update = () => ({ policy: opaque(), lease: lease(state.time), method: 'direct' });
  const restore = async () => {
    const body = { scope, checkpoint: authorityId(initialAuthority), kit: opaque(), encryptedKeys: opaque(), ciphertext: opaque(),
      inventory: opaque(), journal: authorityHead.journal, receipt: null };
    const wire = v7CanonicalBytes({ format: 7, kind: 'authority-restore-material', body,
      signature: authoritySignature('authority-restore-material', body, keys.owner.privateKey) });
    return cleanFence.restore(wire, update());
  };
  const writerPins = { ...writerDomain, generation: generationWire, owner: keys.owner.spki, signing: keys.writer.spki,
    executor: keys.recipient.spki, recovery: keys.recovery.spki, signingHandle: keys.writer.id, recipientHandle: keys.recipient.id };
  const makeWriter = (overrides = {}, selected = fence, independent = value(makeStore())) =>
    createV7OAuthWriter({ ...writerPins, ...overrides }, writerProvider, selected, independent);
  const exchanges: string[] = [];
  const used: string[] = [];
  const readCheckpoint = async () => value(await store.readCurrent(family));
  const run = (head = genesis, hooks: RunHooks = {}, runtime = value(makeWriter())) => runtime.run(head, (ports) => {
    hooks.scope?.(ports);
    const writer: V7OAuthMaterialWriter = ports.writer;
    const exchange: V7GoogleRefreshOptions['exchange'] = async (candidate, binding, canDispatch) => {
      expect(binding).toEqual({ issuer: approved.issuer, tokenEndpoint: approved.tokenEndpoint, clientId: approved.clientId,
        accountSubject: approved.accountSubject, scopes: approved.scopes, audience: approved.audience });
      await hooks.beforeOpen?.(ports, candidate);
      const clear = await ports.resolveRefresh(candidate);
      if (!clear) return ambiguous;
      transfers.push(clear);
      await hooks.beforeDispatch?.(ports, candidate);
      const sent = await ports.dispatch(candidate, () => {
        if (!canDispatch()) return false;
        exchanges.push(Buffer.from(clear).toString('utf8'));
        return true;
      });
      if (!sent) return ambiguous;
      await hooks.afterDispatch?.();
      const reply = hooks.reply ?? 'replacement';
      if (reply === 'ambiguous' || reply === 'invalid-grant') return { kind: reply };
      const access = Buffer.from(accessSecret);
      transfers.push(access);
      const validForMs = hooks.validForMs ?? 900;
      if (reply === 'access-only') return { kind: reply, access, validForMs };
      const refresh = Buffer.from(rotatedSecret);
      transfers.push(refresh);
      return { kind: reply, access, refresh, validForMs };
    };
    const engine = required(createV7GoogleRefresh({ ...ports, writer, generation: generationWire, approved, recipients,
      ownerKey: keys.owner.publicKey, writerKey: keys.writer.publicKey, exchange }));
    return {
      refresh: engine.refresh,
      consume: async (candidate) => { await hooks.beforeUse?.(); return engine.consume(candidate); },
    };
  }, (access) => {
    transfers.push(access);
    expect(Buffer.from(access).toString('utf8')).toBe(accessSecret);
    used.push('used');
    hooks.use?.();
  });
  const request = { installation: scope.installation, pool: scope.pool, epoch: writer.epoch, writer: keys.writer.spki };
  return { paths, state, keys, genesis, installed, initialCheckpoint, generationWire, initialAuthority, authorityHead, authorityWire, publishAuthority,
    family, fence, cleanFence, update, restore, run, checkpoint, makeWriter, makeStore, readCheckpoint, request, store,
    seat, checkpoints, transfers, calls, exchanges, used, observations, writerPins, checkpointPins };
};

type Fixture = Awaited<ReturnType<typeof fixture>>;
const scenario = (name: string, body: (env: Fixture) => Promise<void>) => {
  it(name, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-refresh-'));
    try {
      const env = await fixture(directory);
      await body(env);
      for (const transfer of env.transfers) expect(transfer.every((byte) => byte === 0)).toBe(true);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
};

const openRecovery = async (record: Exclude<V7OAuthRecord, V7OAuthCheckpoint>, pair: Pair) => {
  const recipient = record.body.material.recipients[1];
  const aad = v7OAuthMaterialAad(record);
  const key = await openV7DataKey({ key: pair.privateKey, publicKey: pair.publicKey }, v7OAuthRecipientInfo(record, recipient.kid), aad, recipient);
  if (!key) return undefined;
  try {
    const packed = Buffer.from(record.body.material.sealedValue, 'base64url');
    const open = createDecipheriv('aes-256-gcm', key, Buffer.from(record.body.material.nonce, 'base64url'))
      .setAAD(aad).setAuthTag(packed.subarray(-16));
    return Buffer.concat([open.update(packed.subarray(0, -16)), open.final()]).toString('utf8');
  } finally {
    key.fill(0);
  }
};

describe('Z20 refresh with the installed writer fence and independent owner custody', () => {
  scenario('persists and confirms the exact signed successor before any access, with immutable approval', async (f) => {
    const next = value(await f.run(f.genesis, { beforeDispatch: async (_ports, lease) => {
      expect((await f.readCheckpoint()).body).toEqual({ head: f.genesis, phase: { kind: 'pending', attemptId: lease.attemptId } });
      expect(f.exchanges).toHaveLength(0);
    }, beforeUse: async () => {
      expect((await f.readCheckpoint()).body).toMatchObject({ phase: current, head: { revision: 2 } });
    } }));
    expect(next).toMatchObject({ generationId: f.genesis.generationId, generationDigest: f.genesis.generationDigest, revision: 2 });
    expect((await f.readCheckpoint()).body).toEqual({ head: next, phase: current });
    const material = value(parseV7OAuthRecord(await readFile(f.paths.material)));
    if (material.kind !== 'oauth-successor') throw new Error('Expected real successor');
    expect(material.body.priorDigest).toBe(f.genesis.headDigest);
    expect(await openRecovery(material, f.keys.recovery)).toBe(rotatedSecret);
    expect(await openRecovery(material, f.keys.recipient)).toBeUndefined();
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toEqual(['used']);
    expect(f.calls).toContain('open');
    expect(f.calls.filter((call) => call === 'sign')).toHaveLength(3);
    expect(await f.run(f.genesis)).toEqual(fail);
    const before = await f.readCheckpoint();
    const wire = await readFile(f.paths.material);
    expect(value(await f.run(next, { reply: 'access-only' }))).toEqual(next);
    expect(await readFile(f.paths.material)).toEqual(wire);
    expect(await f.readCheckpoint()).not.toEqual(before);
    expect(f.exchanges).toEqual([initialSecret, rotatedSecret]);
    expect(f.used).toHaveLength(2);
    for (const dir of [f.seat, f.checkpoints]) {
      for (const name of await readdir(dir)) {
        const retained = await readFile(join(dir, name), 'utf8');
        for (const secret of [initialSecret, rotatedSecret, accessSecret]) expect(retained).not.toContain(secret);
      }
    }
  });

  scenario('does not re-exchange after losing the provider response or rolling back just the seat', async (f) => {
    expect(await f.run(f.genesis, { afterDispatch: () => { throw new Error('Provider response lost'); } })).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    await writeFile(f.paths.material, f.generationWire);
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toEqual([]);
  });

  scenario('does not guess after successor fsync but before independent CAS', async (f) => {
    f.state.native = async (request) => {
      if (request.operation !== 'sign' || request.id !== f.keys.checkpoint.id) return;
      if (signingPhase(request.bytes) !== 'current') return;
      expect(value(parseV7OAuthRecord(await readFile(f.paths.material))).kind).toBe('oauth-successor');
      throw new Error('Independent CAS never started');
    };
    expect(await f.run()).toEqual(fail);
    f.state.native = () => {};
    const staged = value(parseV7OAuthRecord(await readFile(f.paths.material)));
    if (staged.kind !== 'oauth-successor') throw new Error('Expected staged successor');
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(await f.run(headFor(staged))).toEqual(fail);
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toHaveLength(0);
  });

  scenario('recovers only the exact independently current pair after losing CAS acknowledgment', async (f) => {
    f.state.ownership = async () => {
      const record = value(parseV7OAuthRecord(await readFile(f.paths.checkpoint)));
      if (record.kind === 'oauth-checkpoint' && record.body.head.revision === 2) throw new Error('Independent CAS acknowledgment lost');
    };
    expect(await f.run()).toEqual(fail);
    f.state.ownership = () => {};
    const archived = await readFile(f.paths.material);
    const next = (await f.readCheckpoint()).body.head;
    expect(next.revision).toBe(2);
    await writeFile(f.paths.material, f.generationWire);
    expect(await f.run(next)).toEqual(fail);
    expect(await f.run(f.genesis)).toEqual(fail);
    expect(f.used).toHaveLength(0);
    await writeFile(f.paths.material, archived);
    expect(value(await f.run(next, { reply: 'access-only' }))).toEqual(next);
    expect(f.exchanges).toEqual([initialSecret, rotatedSecret]);
    expect(f.used).toHaveLength(1);
  });

  scenario('serializes refresh with another exchange, replacement and actual Z16 restore', async (f) => {
    const entered = gate();
    const exit = gate();
    const running = f.run(f.genesis, { afterDispatch: async () => { entered.notify(); await exit.wait; } });
    try {
      await entered.wait;
      expect(await f.run()).toEqual(fail);
      expect((await f.cleanFence.replace(f.update())).ok).toBe(false);
      expect((await f.restore()).ok).toBe(false);
      expect(f.used).toHaveLength(0);
    } finally {
      exit.notify();
      await running;
    }
    const next = value(await running);
    expect(value(await f.restore())).toBeTruthy();
    expect(f.state.stopped).toBe(true);
    expect(await f.run(next)).toEqual(fail);
    expect(await f.run(next, {}, value(f.makeWriter({}, f.cleanFence)))).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toHaveLength(1);
  });

  scenario('refuses absent, stale, forked or foreign checkpoint and material', async (f) => {
    const next = value(await f.run());
    const signedSuccessor = value(parseV7OAuthRecord(await readFile(f.paths.material)));
    if (signedSuccessor.kind !== 'oauth-successor') throw new Error('Expected successor');
    const committed = await readFile(f.paths.checkpoint);
    await unlink(f.paths.checkpoint);
    expect(await f.run(next)).toEqual(fail);
    await writeFile(f.paths.checkpoint, f.initialCheckpoint, { mode: 0o600 });
    expect(await f.run(next)).toEqual(fail);
    await writeFile(f.paths.checkpoint, v7CanonicalBytes(f.checkpoint(next, current, f.keys.writer)));
    expect(await f.run(next)).toEqual(fail);
    await writeFile(f.paths.checkpoint, v7CanonicalBytes(f.checkpoint({ ...next, familyId: randomUUID() })));
    expect(await f.run(next)).toEqual(fail);
    await writeFile(f.paths.checkpoint, committed);
    const fork = signed({ ...signedSuccessor, body: { ...signedSuccessor.body, priorDigest: opaque() } }, f.keys.writer.privateKey);
    await writeFile(f.paths.material, v7CanonicalBytes(fork));
    expect(await f.run(next)).toEqual(fail);
    expect(await f.run(headFor(fork))).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
  });

  for (const reply of ['invalid-grant', 'ambiguous'] as const) {
    scenario(`records ${reply} as suspended and never resumes that grant`, async (f) => {
      expect(await f.run(f.genesis, { reply })).toEqual(fail);
      expect((await f.readCheckpoint()).body.phase).toEqual({ kind: 'suspended' });
      expect(await f.run()).toEqual(fail);
      expect(f.exchanges).toEqual([initialSecret]);
      expect(f.used).toHaveLength(0);
    });
  }

  scenario('expires at the dispatch or consumption boundary and wipes every transferred buffer', async (f) => {
    expect(await f.run(f.genesis, { validForMs: 3, beforeUse: () => { f.state.time += 3; } })).toEqual(fail);
    const next = (await f.readCheckpoint()).body.head;
    expect(next.revision).toBe(2);
    expect(await f.run(next, { beforeDispatch: () => { f.state.time += 30_000; } })).toEqual(fail);
    expect(await f.run(next)).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toHaveLength(0);
  });

  scenario('loses dispatch authority even if one signed authority observation is still valid', async (f) => {
    expect(await f.run(f.genesis, { beforeDispatch: async () => {
      await writeFile(f.paths.independent, f.authorityWire({ ...f.authorityHead, policy: opaque() }));
    } })).toEqual(fail);
    await f.publishAuthority(f.initialAuthority);
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toEqual([]);
    expect(f.used).toEqual([]);
  });

  scenario('binds native keys, writer principal, independent domain and signed enrollment at construction', async (f) => {
    const foreign = keypair();
    const garbageSPKI = randomBytes(91).toString('base64url');
    for (const input of [{ principal: f.checkpointPins.principal }, { storageDomain: f.checkpointPins.storageDomain },
      { owner: f.writerPins.signing }, { signingHandle: foreign.id }, { recipientHandle: foreign.id }, { recovery: foreign.spki },
      { generation: Buffer.from('not canonical') }, { generation: f.initialCheckpoint }, { owner: garbageSPKI }, { directory: './executor' },
      { directory: f.checkpoints }, { directory: dirname(f.checkpoints) }, { directory: join(f.checkpoints, 'executor') },
      { directory: `${f.seat}/../${f.checkpoints}` }]) {
      expect(f.makeWriter(input)).toEqual(invalid);
    }
    const root = value(parseV7OAuthRecord(f.generationWire));
    expect(f.makeWriter({ generation: v7CanonicalBytes(signed(root, foreign.privateKey)) })).toEqual(invalid);
    for (const input of [{ signer: garbageSPKI }, { signingHandle: foreign.id }, { genesis: { ...f.genesis, revision: 3 } }, { directory: 7 }]) {
      expect(f.makeStore(input)).toEqual(invalid);
    }
    expect(await value(f.makeWriter()).run(f.genesis, () => undefined, () => {})).toEqual(invalid);
    expect(f.exchanges).toHaveLength(0);
  });

  scenario('applies independent CAS only to exactly current and authorized state', async (f) => {
    expect(await f.store.readCurrent({ ...f.family, familyId: randomUUID() })).toEqual(invalid);
    expect(await f.store.compareAndSwap(null, f.installed)).toEqual(wrongCurrent);
    expect(await f.store.compareAndSwap(f.installed, f.installed)).toEqual(invalid);
    f.state.principal = false;
    expect(await f.store.readCurrent(f.family)).toEqual(fail);
    f.state.principal = true;
    await writeFile(f.paths.checkpoint, Buffer.alloc(0));
    expect(await f.store.readCurrent(f.family)).toEqual(fail);
    await unlink(f.paths.checkpoint);
    await mkdir(f.paths.checkpoint, { mode: 0o700 });
    expect(await f.store.readCurrent(f.family)).toEqual(fail);
    await rm(f.paths.checkpoint, { recursive: true, force: true });
    expect(await f.store.compareAndSwap(null, f.checkpoint(f.genesis, current, f.keys.writer))).toEqual(invalid);
    expect(await f.store.compareAndSwap(null, f.checkpoint(f.genesis, { kind: 'pending', attemptId: randomUUID() }))).toEqual(invalid);
    value(await f.store.compareAndSwap(null, f.installed));
    const checkpointService = value(f.makeStore());
    value(await f.fence.withCurrentWriter(f.request, async (lease) => {
      const authorize: Parameters<typeof checkpointService.transition>[2] = async (issue) => {
        const checked = await lease.check();
        return checked.ok ? ok(issue()) : checked;
      };
      expect(await checkpointService.transition(f.installed, f.installed.body, authorize)).toEqual(invalid);
      const pending = value(await checkpointService.transition(f.installed,
        { head: f.genesis, phase: { kind: 'pending', attemptId: randomUUID() } }, authorize));
      expect(await checkpointService.transition(pending, pending.body, authorize)).toEqual(invalid);
      expect(await checkpointService.transition(pending, { head: { ...f.genesis, revision: 5 }, phase: current }, authorize)).toEqual(invalid);
      const suspended = value(await checkpointService.transition(pending, { head: f.genesis, phase: { kind: 'suspended' } }, authorize));
      expect(await checkpointService.transition(suspended, f.installed.body, authorize)).toEqual(invalid);
    }));
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toHaveLength(0);
  });

  scenario('refuses writer-clock rollback, expiry, unconfirmed samples and lost seat attestation', async (f) => {
    for (const request of [{ ...f.request, pool: randomUUID() }, { ...f.request, installation: randomUUID() }, { ...f.request, epoch: 2 },
      { ...f.request, writer: f.keys.replacementWriter.spki }, { ...f.request, epoch: 0 }]) {
      expect((await f.fence.withCurrentWriter(request, () => Promise.reject(new Error('Unbound writer ran')))).ok).toBe(false);
    }
    f.state.active = false;
    expect(await f.run()).toEqual(fail);
    f.state.active = true;
    value(await f.fence.withCurrentWriter(f.request, async (lease) => {
      f.state.time -= 1;
      expect(lease.sample()).toBeUndefined();
      f.state.time += 1;
      expect((await lease.check()).ok).toBe(false);
    }));
    value(await f.fence.withCurrentWriter(f.request, async (lease) => {
      f.state.clock = () => { throw new Error('Untrusted clock'); };
      expect(lease.sample()).toBeUndefined();
      expect((await lease.check()).ok).toBe(false);
      f.state.clock = () => f.state.time;
    }));
    value(await f.fence.withCurrentWriter(f.request, async (lease) => {
      f.state.beforeObserved = () => { throw new Error('Lost owner contact'); };
      expect((await lease.check()).ok).toBe(false);
      expect(lease.sample()).toBeUndefined();
      f.state.beforeObserved = () => {};
    }));
    value(await f.fence.withCurrentWriter(f.request, async (lease) => {
      f.state.confirmClock = () => false;
      expect((await lease.check()).ok).toBe(false);
      f.state.confirmClock = () => true;
    }));
    f.state.time = f.authorityHead.lease.expiresAt;
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toHaveLength(0);
  });

  scenario('refuses malformed or unavailable material before reserving an attempt', async (f) => {
    expect(value(await withV7Lock(f.seat, async () => ok(await f.run())))).toEqual(fail);
    for (const bytes of [Buffer.alloc(0), Buffer.from('not a material record'), f.initialCheckpoint]) {
      await writeFile(f.paths.material, bytes);
      expect(await f.run()).toEqual(fail);
    }
    const record = value(parseV7OAuthRecord(f.generationWire));
    await writeFile(f.paths.material, v7CanonicalBytes(signed(record, f.keys.writer.privateKey)));
    expect(await f.run()).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase).toEqual(current);
    expect(f.exchanges).toHaveLength(0);
  });

  scenario('rejects duplicate or mismatched leases and never dispatches more than once in scope', async (f) => {
    let scoped: Scoped | undefined;
    let savedLease: V7OAuthRefreshLease | undefined;
    value(await f.run(f.genesis, { scope: (ports) => { scoped = ports; }, beforeOpen: async (ports, lease) => {
      savedLease = lease;
      const foreign = { tenantId: f.family.tenantId, familyId: randomUUID() };
      expect(ports.tryFence(foreign)).toBeUndefined();
      expect(ports.tryFence(f.family)).toBeUndefined();
      expect(await ports.readAuthority(foreign)).toBeUndefined();
      expect(await ports.readMaterial(foreign)).toBeUndefined();
      expect(await ports.writer.begin({ ...f.genesis, revision: 0 })).toEqual(invalid);
      expect(await ports.writer.begin(f.genesis)).toEqual(fail);
      expect(await ports.resolveRefresh({ ...lease, attemptId: 'malformed' })).toBeUndefined();
      expect(await ports.resolveRefresh({ ...lease, head: { ...lease.head, revision: 7 } })).toBeUndefined();
      expect(await ports.dispatch(lease, () => 'premature')).toBeUndefined();
      expect(await ports.writer.finish(lease, { kind: 'replacement', refresh: Buffer.alloc(0) })).toEqual(invalid);
      expect(await ports.writer.finish({ ...lease, attemptId: randomUUID() }, { kind: 'access-only' })).toEqual(fail);
    }, beforeDispatch: async (ports, lease) => {
      expect(await ports.resolveRefresh(lease)).toBeUndefined();
    }, afterDispatch: async () => {
      expect(await required(scoped).dispatch(required(savedLease), () => 'repeat')).toBeUndefined();
    } }));
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toHaveLength(1);
  });

  scenario('does not finish successful refresh material without one authorized dispatch', async (f) => {
    expect(await f.run(f.genesis, { beforeOpen: async (ports, lease) => {
      expect(await ports.writer.finish(lease, { kind: 'access-only' })).toEqual(fail);
    } })).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(f.exchanges).toHaveLength(0);
  });

  scenario('wipes a native-opened token if authority is lost before handing it to the provider', async (f) => {
    f.state.native = (request) => {
      if (request.operation === 'open') f.state.observed = false;
    };
    expect(await f.run()).toEqual(fail);
    expect(f.transfers).toHaveLength(1);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(f.exchanges).toHaveLength(0);
    expect(f.used).toHaveLength(0);
  });

  scenario('refuses the old material if it disappears before native opening', async (f) => {
    expect(await f.run(f.genesis, { beforeOpen: () => unlink(f.paths.material) })).toEqual(fail);
    expect(f.exchanges).toHaveLength(0);
    expect(f.used).toHaveLength(0);
  });

  scenario('refuses provider output if the signed prior head disappears before sealing', async (f) => {
    expect(await f.run(f.genesis, { afterDispatch: () => unlink(f.paths.material) })).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(f.used).toHaveLength(0);
  });

  for (const operation of ['open', 'sign'] as const) {
    scenario(`does not continue on a native ${operation} failure`, async (f) => {
      f.state.native = (request) => {
        if (request.operation === operation && request.scope.purpose !== 'owner-signing') throw new Error('Native custody unavailable');
      };
      expect(await f.run()).toEqual(fail);
      expect(await f.run()).toEqual(fail);
      expect(f.exchanges).toHaveLength(operation === 'sign' ? 1 : 0);
      expect(f.used).toHaveLength(0);
    });
  }

  scenario('refuses a deadline that expires during sealing or publication', async (f) => {
    f.state.native = (request) => {
      if (request.operation === 'sign' && request.id === f.keys.writer.id) f.state.time += 30_000;
    };
    expect(await f.run()).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(await readFile(f.paths.material)).toEqual(Buffer.from(f.generationWire));
    expect(f.exchanges).toHaveLength(1);
    expect(f.used).toHaveLength(0);
  });

  scenario('cannot acknowledge access-only using an earlier signed checkpoint', async (f) => {
    f.state.sign = (pair, request) => request.id === f.keys.checkpoint.id && signingPhase(request.bytes) === 'current'
      ? Buffer.from(f.installed.signature, 'base64url') : signature(pair.privateKey, request.bytes);
    expect(await f.run(f.genesis, { reply: 'access-only' })).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(await f.run()).toEqual(fail);
    expect(f.exchanges).toEqual([initialSecret]);
    expect(f.used).toHaveLength(0);
  });

  scenario('does not publish over a changed prior digest during native signing', async (f) => {
    f.state.native = (request) => {
      if (request.operation === 'sign' && request.id === f.keys.writer.id) return writeFile(f.paths.material, f.initialCheckpoint);
    };
    expect(await f.run()).toEqual(fail);
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(await readFile(f.paths.material)).toEqual(Buffer.from(f.initialCheckpoint));
    expect(f.used).toHaveLength(0);
  });

  scenario('holds the pending checkpoint if authority expires before its final CAS', async (f) => {
    f.state.native = (request) => {
      if (request.operation === 'sign' && request.id === f.keys.checkpoint.id && signingPhase(request.bytes) === 'current') f.state.time += 30_000;
    };
    expect(await f.run()).toEqual(fail);
    const staged = value(parseV7OAuthRecord(await readFile(f.paths.material)));
    expect(staged.kind).toBe('oauth-successor');
    expect((await f.readCheckpoint()).body.phase.kind).toBe('pending');
    expect(f.used).toHaveLength(0);
  });

  scenario('revalidates both signed observations after checkpoint commit and before cached access', async (f) => {
    expect(await f.run(f.genesis, { beforeUse: () => { f.state.observed = false; } })).toEqual(fail);
    f.state.observed = true;
    const next = (await f.readCheckpoint()).body.head;
    expect(next.revision).toBe(2);
    expect(f.used).toHaveLength(0);
    expect(value(await f.run(next, { reply: 'access-only' }))).toEqual(next);
    expect(f.used).toHaveLength(1);
  });

  scenario('invalidates captured fences and ports outside the exclusive pool scope', async (f) => {
    let lease: V7CurrentWriterLease | undefined;
    value(await f.fence.withCurrentWriter(f.request, async (current) => { lease = current; expect((await current.check()).ok).toBe(true); }));
    expect(required(lease).sample()).toBeUndefined();
    expect((await required(lease).check()).ok).toBe(false);
    let scoped: Scoped | undefined;
    value(await f.run(f.genesis, { scope: (ports) => { scoped = ports; } }));
    const captured = required(scoped);
    expect(captured.clock()).toBeUndefined();
    expect(captured.tryFence(f.family)).toBeUndefined();
    expect(await captured.readMaterial(f.family)).toBeUndefined();
    expect(await captured.readAuthority(f.family)).toBeUndefined();
    expect(await captured.writer.begin(f.genesis)).toEqual(fail);
    expect(await captured.resolveRefresh({ attemptId: randomUUID(), head: f.genesis })).toBeUndefined();
    expect(() => { captured.useAccess(Buffer.from(accessSecret)); }).toThrow();
  });
});
