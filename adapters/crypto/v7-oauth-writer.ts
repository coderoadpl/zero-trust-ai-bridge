import { createCipheriv, createDecipheriv, createHash, createPublicKey, randomBytes, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import {
  parseV7OAuthRecord, v7OAuthCheckpointMatches, v7OAuthDigestBytes, v7OAuthHeadMatches, v7OAuthMaterialAad,
  v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes, v7OAuthSuccessorMatches,
  type V7OAuthCheckpoint, type V7OAuthFamilyRef, type V7OAuthGeneration, type V7OAuthHeadRef,
  type V7OAuthRecord, type V7OAuthRefreshLease, type V7OAuthRefreshOutcome, type V7OAuthResult, type V7OAuthSuccessor,
} from '#core/contract/v7-oauth.ts';
import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok } from '#core/domain/result.ts';

import type { createV7AuthorityFence, V7CurrentWriterLease } from './v7-fence-restore.ts';
import { sealV7DataKey } from './v7-hpke.ts';
import { createMacosV7KeyStore, type SecureEnclaveProvider } from './v7-key-store/macos/backend.ts';
import { isV7FileError, readV7Bytes, replaceV7Bytes, v7ApprovalStateInvalid, withV7Lock, type V7IssueGate } from './v7-local-store.ts';
import type { V7OAuthCheckpointStore } from './v7-oauth-checkpoint.ts';

const bytes = z.instanceof(Uint8Array);
const token = bytes.refine((value) => value.byteLength > 0 && value.byteLength <= 8192);
const familySchema = z.strictObject({ tenantId: uuidSchema, familyId: uuidSchema });
const headSchema = familySchema.extend({ generationId: uuidSchema, generationDigest: v7DigestSchema,
  revision: z.int().positive(), headDigest: v7DigestSchema, writerEpoch: z.int().positive() });
const attemptSchema = z.strictObject({ head: headSchema, attemptId: uuidSchema });
const outcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('replacement'), refresh: token }),
  z.strictObject({ kind: z.literal('access-only') }),
  z.strictObject({ kind: z.literal('ambiguous') }),
  z.strictObject({ kind: z.literal('invalid-grant') }),
]);
const spki = v7Base64url(91);
const binding = z.strictObject({ installationId: uuidSchema, deviceId: uuidSchema, uid: z.int().positive().max(0xffff_fffe),
  accessGroup: z.string().min(1).max(128).regex(/^[A-Za-z0-9]+\.[A-Za-z0-9.-]+$/u) });
const directorySchema = z.string().startsWith('/').refine((path) => path.slice(1).split('/').every((part) =>
  part.length > 0 && part !== '.' && part !== '..' && !part.includes('\0')));
const custody = z.strictObject({ binding, principal: uuidSchema, storageDomain: uuidSchema, directory: directorySchema });
const handleId = z.templateLiteral([uuidSchema, '.', v7DigestSchema]);
const checkpointPins = custody.extend({ genesis: headSchema, signer: spki, signingHandle: handleId });
const writerPins = custody.extend({ generation: bytes, owner: spki, signing: spki, executor: spki, recovery: spki,
  signingHandle: handleId, recipientHandle: handleId });
const checkpointName = 'oauth-checkpoint.json';
const materialName = 'oauth-material.json';
const invalid = () => err('invalid' as const);
const suspended = () => err('suspended' as const);
const conflict = () => err('conflict' as const);
const currentPhase = { kind: 'current' } as const;
const suspendedPhase = { kind: 'suspended' } as const;

type Material = V7OAuthGeneration | V7OAuthSuccessor;
type CheckpointBody = V7OAuthCheckpoint['body'];
type AuthorityFence = Extract<ReturnType<typeof createV7AuthorityFence>, { ok: true }>['value'];
type Custody = z.infer<typeof custody>;
type WriterPins = z.infer<typeof writerPins>;
type Native = ReturnType<typeof createMacosV7KeyStore>;
type WriterKeys = { native: Native; owner: KeyObject; signing: KeyObject; executor: KeyObject; recovery: KeyObject };
type Attempt = { lease: V7OAuthRefreshLease; checkpoint: V7OAuthCheckpoint; preceding: V7OAuthCheckpoint; opening: boolean; opened: boolean };

const digest = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');
const materialHead = (record: Material) => v7OAuthMaterialHead(record, digest(v7OAuthDigestBytes(record)));
const checkpointDigest = (record: V7OAuthCheckpoint) => digest(v7CanonicalBytes(record));
const kid = (key: KeyObject) => digest(key.export({ type: 'spki', format: 'der' }));
const sameFamily = (a: V7OAuthFamilyRef, b: V7OAuthFamilyRef) => a.tenantId === b.tenantId && a.familyId === b.familyId;
const sameGeneration = (a: V7OAuthHeadRef, b: V7OAuthHeadRef) => sameFamily(a, b) && a.generationId === b.generationId &&
  a.generationDigest === b.generationDigest && a.writerEpoch === b.writerEpoch;
const publicKey = (pin: string) => {
  const der = Buffer.from(pin, 'base64url');
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' || kid(key) !== digest(der)) throw new Error('Invalid OAuth key');
  return key;
};
const signedBy = (record: V7OAuthRecord, key: KeyObject) => verify('sha256', v7OAuthSigningBytes(record),
  { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(record.signature, 'base64url'));
const keyScope = <P extends 'owner-signing' | 'executor-signing' | 'executor-recipient'>(tenantId: string, purpose: P) =>
  ({ tenantId, purpose, floor: 'hardware-required' as const });
const stateFile = (directory: string, name: string) => `${directory}/${name}`;
const locked = async <T>(directory: string, task: (checked: string) => Promise<V7OAuthResult<T>>): Promise<V7OAuthResult<T>> => {
  try {
    const result = await withV7Lock(directory, async (checked) => ok(await task(checked)));
    return result.ok ? result.value : suspended();
  } catch {
    return suspended();
  }
};
const readWire = async (directory: string, name: string) => readV7Bytes(stateFile(directory, name), v7MaxWireBytes, true);

const mayAdvance = (genesis: V7OAuthHeadRef, previous: V7OAuthCheckpoint | null, next: CheckpointBody) => {
  if (!previous) return next.phase.kind === 'current' && v7OAuthHeadMatches(genesis, next.head);
  const { head, phase } = previous.body;
  const unchanged = v7OAuthHeadMatches(head, next.head);
  if (phase.kind === 'current') return next.phase.kind === 'pending' && unchanged;
  return phase.kind === 'pending' && (next.phase.kind === 'suspended' ? unchanged : next.phase.kind === 'current' &&
    (unchanged || (sameGeneration(head, next.head) && next.head.revision === head.revision + 1 && next.head.headDigest !== head.headDigest)));
};

export const createV7OAuthCheckpointStore = (
  raw: unknown, provider: SecureEnclaveProvider, confirmRetainedOwner: (identity: Readonly<Custody>) => Promise<unknown>,
) => {
  const parsed = checkpointPins.safeParse(raw);
  if (!parsed.success) return invalid();
  const { genesis, signingHandle, signer, ...custody } = parsed.data;
  try {
    const key = publicKey(signer);
    const signingKid = kid(key);
    if (!signingHandle.endsWith(`.${signingKid}`) || genesis.revision !== 1 || genesis.headDigest !== genesis.generationDigest) return invalid();
    const identity = Object.freeze({ ...custody, binding: Object.freeze(custody.binding) });
    const native = createMacosV7KeyStore(identity.binding, provider);
    const authenticated = (wire: Uint8Array) => {
      const record = parseV7OAuthRecord(wire);
      return record.ok && record.value.kind === 'oauth-checkpoint' && sameGeneration(genesis, record.value.body.head) &&
        signedBy(record.value, key) ? record.value : undefined;
    };
    const read = async (directory: string) => {
      const raw = await readWire(directory, checkpointName).catch((failure: unknown) => {
        if (isV7FileError(failure, 'ENOENT')) return undefined;
        throw failure;
      });
      if (!raw) return null;
      const checkpoint = raw.ok ? authenticated(raw.value) : undefined;
      if (!checkpoint) throw new Error('Invalid independent OAuth checkpoint');
      return checkpoint;
    };
    const owns = async (directory: string) => await confirmRetainedOwner(Object.freeze({ ...identity, directory })) === true;
    const onOwner = <T>(task: (directory: string) => Promise<V7OAuthResult<T>>) => locked(identity.directory, async (directory) =>
      await owns(directory) ? task(directory) : suspended());
    const readCurrent: V7OAuthCheckpointStore['readCurrent'] = async (family) => {
      const selector = familySchema.safeParse(family);
      if (!selector.success || !sameFamily(genesis, selector.data)) return invalid();
      return onOwner(async (directory) => {
        const found = await read(directory);
        return found ? ok(found) : suspended();
      });
    };
    const commit = async (expected: V7OAuthCheckpoint | null, propose: () => Promise<V7OAuthCheckpoint | undefined>, gate?: V7IssueGate) =>
      onOwner(async (directory) => {
        const previous = await read(directory);
        const fingerprint = previous && checkpointDigest(previous);
        if (fingerprint !== (expected && checkpointDigest(expected))) return conflict();
        const next = await propose();
        if (!next) return suspended();
        const wire = v7CanonicalBytes(next);
        const record = authenticated(wire);
        if (!record || !mayAdvance(genesis, previous, record.body)) return invalid();
        const saved = await replaceV7Bytes(directory, checkpointName, wire, async () => {
          const live = await read(directory);
          return (live && checkpointDigest(live)) === fingerprint ? ok(true) : v7ApprovalStateInvalid();
        }, undefined, gate);
        if (!saved.ok || !await owns(directory)) return suspended();
        const confirmed = await read(directory);
        return confirmed && checkpointDigest(confirmed) === digest(wire) ? ok(confirmed) : suspended();
      });
    const compareAndSwap: V7OAuthCheckpointStore['compareAndSwap'] = async (expected, next) => {
      if (expected !== null) return invalid();
      const saved = await commit(null, () => Promise.resolve(next));
      return saved.ok ? ok(undefined) : saved;
    };
    const transition = (expected: V7OAuthCheckpoint, body: CheckpointBody, gate: V7IssueGate, preceding?: V7OAuthCheckpoint) =>
      commit(expected, async () => {
        const proposed = { format: 7, kind: 'oauth-checkpoint', body } as const;
        const signature = await native.sign(signingHandle, keyScope(genesis.tenantId, 'owner-signing'), v7OAuthSigningBytes(proposed));
        if (!signature.ok) return undefined;
        const next = { ...proposed, signature: Buffer.from(signature.value).toString('base64url') };
        return preceding && checkpointDigest(preceding) === checkpointDigest(next) ? undefined : next;
      }, gate);
    const separateFrom = (directory: string) => identity.directory !== directory &&
      !identity.directory.startsWith(`${directory}/`) && !directory.startsWith(`${identity.directory}/`);
    const pin = Object.freeze({ principal: identity.principal, device: identity.binding.deviceId, installation: identity.binding.installationId,
      storageDomain: identity.storageDomain, signingKid, signer: key });
    return ok(Object.freeze({ readCurrent, compareAndSwap, transition, separateFrom, pin }));
  } catch {
    return invalid();
  }
};

type Independent = Extract<ReturnType<typeof createV7OAuthCheckpointStore>, { ok: true }>['value'];

const sealSuccessor = async (generation: V7OAuthGeneration, prior: V7OAuthHeadRef, refresh: Uint8Array, pins: WriterPins, keys: WriterKeys) => {
  const { tenantId, familyId, generationId, writer } = generation.body;
  const [executor, recovery] = generation.body.material.recipients;
  const record: V7OAuthSuccessor = { format: 7, kind: 'oauth-successor', signature: '', body: {
    tenantId, familyId, generationId, writer, revision: prior.revision + 1, generationDigest: prior.generationDigest, priorDigest: prior.headDigest,
    material: { nonce: '', sealedValue: '', recipients: [executor, recovery] },
  } };
  const aad = v7OAuthMaterialAad(record);
  const nonce = randomBytes(12);
  const key = randomBytes(32);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const sealedValue = Buffer.concat([cipher.update(refresh), cipher.final(), cipher.getAuthTag()]).toString('base64url');
    const wrappedExecutor = await sealV7DataKey(keys.executor, v7OAuthRecipientInfo(record, executor.kid), aad, key);
    const wrappedRecovery = await sealV7DataKey(keys.recovery, v7OAuthRecipientInfo(record, recovery.kid), aad, key);
    record.body.material = { nonce: nonce.toString('base64url'), sealedValue,
      recipients: [{ ...executor, ...wrappedExecutor }, { ...recovery, ...wrappedRecovery }] };
    const signed = await keys.native.sign(pins.signingHandle, keyScope(tenantId, 'executor-signing'), v7OAuthSigningBytes(record));
    if (!signed.ok) return undefined;
    return { ...record, signature: Buffer.from(signed.value).toString('base64url') };
  } finally {
    key.fill(0);
  }
};

const openMaterial = async (material: Material, pins: WriterPins, native: Native) => {
  const recipient = material.body.material.recipients[0];
  const aad = v7OAuthMaterialAad(material);
  const unwrapped = await native.open(pins.recipientHandle, keyScope(material.body.tenantId, 'executor-recipient'),
    { enc: recipient.enc, wrappedKey: recipient.wrappedKey, info: v7OAuthRecipientInfo(material, recipient.kid), aad });
  if (!unwrapped.ok) return undefined;
  let block: Buffer | undefined;
  let final: Buffer | undefined;
  try {
    const packed = Buffer.from(material.body.material.sealedValue, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', unwrapped.value, Buffer.from(material.body.material.nonce, 'base64url'))
      .setAAD(aad).setAuthTag(packed.subarray(-16));
    block = decipher.update(packed.subarray(0, -16));
    final = decipher.final();
    return Buffer.concat([block, final]);
  } finally {
    unwrapped.value.fill(0);
    block?.fill(0);
    final?.fill(0);
  }
};

const scopedWriter = (pins: WriterPins, keys: WriterKeys, generation: V7OAuthGeneration, independent: Independent, authority: V7CurrentWriterLease) => {
  const genesis = materialHead(generation);
  const { tenantId, familyId } = genesis;
  const family = { tenantId, familyId };
  const writerPin = generation.body.writer;
  let attempt: Attempt | undefined;
  let borrow = false;
  let closed = false;
  let consumed = false;
  let started = false;
  let finished = false;
  let dispatched = false;
  let transferred: Uint8Array | undefined;
  const clock = () => closed ? undefined : authority.sample();
  const tryFence = (requested: V7OAuthFamilyRef) => {
    if (!sameFamily(family, requested) || borrow || clock() === undefined) return undefined;
    borrow = true;
    let released = false;
    return {
      held: () => !released && clock() !== undefined,
      release: (disposition: 'keep' | 'suspend') => {
        if (released) return;
        released = true;
        borrow = false;
        if (disposition === 'suspend') closed = true;
      },
    };
  };
  const readMaterialRecord = async (directory: string) => {
    const wire = await readWire(directory, materialName);
    if (!wire.ok) return undefined;
    const parsed = parseV7OAuthRecord(wire.value);
    if (!parsed.ok || parsed.value.kind === 'oauth-checkpoint') return undefined;
    const material = parsed.value;
    const head = materialHead(material);
    if (material.kind === 'oauth-generation') {
      return v7OAuthHeadMatches(genesis, head) && signedBy(material, keys.owner) ? { wire: wire.value, material, head } : undefined;
    }
    const prior = { ...head, headDigest: material.body.priorDigest, revision: head.revision - 1 };
    return v7OAuthSuccessorMatches(generation.body, genesis.generationDigest, prior, material.body, writerPin) && signedBy(material, keys.signing)
      ? { wire: wire.value, material, head } : undefined;
  };
  const readAuthority = async (requested: V7OAuthFamilyRef) => {
    if (!sameFamily(family, requested) || clock() === undefined) return undefined;
    const record = await independent.readCurrent(family);
    if (!record.ok || !(await authority.check()).ok) return undefined;
    const checkpoint = v7CanonicalBytes(record.value);
    return { checkpoint, latestDigest: digest(checkpoint), writer: { ...writerPin } };
  };
  const readMaterial = async (requested: V7OAuthFamilyRef) => {
    if (!sameFamily(family, requested) || clock() === undefined) return undefined;
    const result = await locked(pins.directory, async (directory) => ok(await readMaterialRecord(directory)));
    return result.ok ? result.value?.wire : undefined;
  };
  const checkAtIssue: V7IssueGate = async (issue) => {
    const checked = await authority.check();
    return checked.ok && clock() !== undefined ? ok(issue()) : v7ApprovalStateInvalid();
  };
  const begin = async (expected: V7OAuthHeadRef): Promise<V7OAuthResult<V7OAuthRefreshLease>> => {
    const wanted = headSchema.safeParse(expected);
    if (!wanted.success) return invalid();
    if (started || clock() === undefined) return suspended();
    started = true;
    const local = await locked(pins.directory, async (dir) => ok(await readMaterialRecord(dir)));
    const current = await independent.readCurrent(family);
    if (!local.ok || !local.value || !v7OAuthHeadMatches(local.value.head, wanted.data) || !current.ok ||
      !v7OAuthCheckpointMatches(current.value.body, { head: wanted.data, phase: currentPhase })) return suspended();
    const lease = { head: wanted.data, attemptId: randomUUID() };
    const pending = { head: lease.head, phase: { kind: 'pending', attemptId: lease.attemptId } } as const;
    const saved = await independent.transition(current.value, pending, checkAtIssue);
    if (!saved.ok || !(await authority.check()).ok) return suspended();
    attempt = { lease, checkpoint: saved.value, preceding: current.value, opening: false, opened: false };
    return ok(structuredClone(lease));
  };
  const checkAttempt = async (candidate: V7OAuthRefreshLease) => {
    const lease = attemptSchema.safeParse(candidate);
    if (!lease.success || !attempt || finished || attempt.lease.attemptId !== lease.data.attemptId ||
      !v7OAuthHeadMatches(attempt.lease.head, lease.data.head) || clock() === undefined) return undefined;
    const current = await independent.readCurrent(family);
    return current.ok && checkpointDigest(current.value) === checkpointDigest(attempt.checkpoint) && (await authority.check()).ok ? attempt : undefined;
  };
  const resolveRefresh = async (candidate: V7OAuthRefreshLease) => {
    const pending = await checkAttempt(candidate);
    if (!pending || pending.opening) return undefined;
    pending.opening = true;
    const result = await locked(pins.directory, async (dir) => {
      const local = await readMaterialRecord(dir);
      if (!local || !v7OAuthHeadMatches(local.head, pending.lease.head)) return suspended();
      transferred = await openMaterial(local.material, pins, keys.native);
      return ok(token.safeParse(transferred).success);
    });
    if (result.ok && result.value && await checkAttempt(candidate)) {
      pending.opened = true;
      return transferred;
    }
    transferred?.fill(0);
    return undefined;
  };
  const dispatch = async <T>(candidate: V7OAuthRefreshLease, issue: () => T): Promise<T | undefined> => {
    const pending = await checkAttempt(candidate);
    if (!pending?.opened || dispatched || clock() === undefined) return undefined;
    dispatched = true;
    return issue();
  };
  const finish = async (candidate: V7OAuthRefreshLease, raw: V7OAuthRefreshOutcome): Promise<V7OAuthResult<V7OAuthHeadRef>> => {
    const outcome = outcomeSchema.safeParse(raw);
    if (!outcome.success) return invalid();
    const { data } = outcome;
    transferred?.fill(0);
    try {
      const pending = await checkAttempt(candidate);
      if (!pending || finished) return suspended();
      finished = true;
      const prior = pending.lease.head;
      if (data.kind === 'ambiguous' || data.kind === 'invalid-grant') {
        await independent.transition(pending.checkpoint, { head: prior, phase: suspendedPhase }, checkAtIssue);
        return suspended();
      }
      if (!dispatched) return suspended();
      const material = await locked(pins.directory, async (directory) => {
        const local = await readMaterialRecord(directory);
        if (!local || !v7OAuthHeadMatches(local.head, prior)) return suspended();
        if (data.kind === 'access-only') return ok(prior);
        const successor = await sealSuccessor(generation, prior, data.refresh, pins, keys);
        if (!successor || !v7OAuthSuccessorMatches(generation.body, genesis.generationDigest, prior, successor.body, writerPin) ||
          !signedBy(successor, keys.signing)) return suspended();
        const head = materialHead(successor);
        const saved = await replaceV7Bytes(directory, materialName, v7CanonicalBytes(successor), async () => {
          const live = await readMaterialRecord(directory);
          return live && v7OAuthHeadMatches(live.head, prior) ? ok(true) : v7ApprovalStateInvalid();
        }, undefined, checkAtIssue);
        if (!saved.ok) return suspended();
        const confirmed = await readMaterialRecord(directory);
        return confirmed && v7OAuthHeadMatches(confirmed.head, head) ? ok(head) : suspended();
      });
      if (!material.ok) return material;
      const target = { head: material.value, phase: currentPhase };
      const confirmed = await independent.transition(pending.checkpoint, target, checkAtIssue, pending.preceding);
      if (!confirmed.ok || !(await authority.check()).ok) return suspended();
      return ok(material.value);
    } finally {
      if (data.kind === 'replacement') data.refresh.fill(0);
    }
  };
  const useAccess = (use: (access: Uint8Array) => void) => (access: Uint8Array) => {
    if (consumed || !borrow || clock() === undefined) throw new Error('OAuth access outside current writer scope');
    consumed = true;
    use(access);
  };
  const close = () => { closed = true; transferred?.fill(0); };
  const ports = { writer: { begin, finish }, tryFence, readAuthority, readMaterial, clock, resolveRefresh, dispatch };
  return { ports, close, useAccess };
};

type Engine = { refresh(head: V7OAuthHeadRef): Promise<V7OAuthResult<V7OAuthHeadRef>>; consume(head: V7OAuthHeadRef): Promise<boolean> };

export const createV7OAuthWriter = (raw: unknown, provider: SecureEnclaveProvider, fence: AuthorityFence, independent: Independent) => {
  const parsed = writerPins.safeParse(raw);
  if (!parsed.success) return invalid();
  const pins = parsed.data;
  const generation = parseV7OAuthRecord(pins.generation);
  if (!generation.ok || generation.value.kind !== 'oauth-generation') return invalid();
  const root = generation.value;
  try {
    const owner = publicKey(pins.owner);
    const signing = publicKey(pins.signing);
    const executor = publicKey(pins.executor);
    const recovery = publicKey(pins.recovery);
    const { writer, material: { recipients }, poolId } = root.body;
    const { signingKid, principal, storageDomain, device, installation, signer } = independent.pin;
    if (writer.executorId !== pins.principal || installation !== pins.binding.installationId || principal === pins.principal ||
      device === pins.binding.deviceId || storageDomain === pins.storageDomain || !independent.separateFrom(pins.directory) ||
      new Set([kid(owner), kid(signing), kid(executor), kid(recovery), signingKid]).size !== 5 ||
      root.body.ownerKid !== kid(owner) || writer.signingKid !== kid(signing) || !pins.signingHandle.endsWith(`.${writer.signingKid}`) ||
      recipients[0].kid !== kid(executor) || recipients[1].kid !== kid(recovery) || !pins.recipientHandle.endsWith(`.${recipients[0].kid}`) ||
      !signedBy(root, owner)) return invalid();
    const keys = { owner, signing, executor, recovery, native: createMacosV7KeyStore(pins.binding, provider) };
    const run = async (head: V7OAuthHeadRef, assemble: (ports: ReturnType<typeof scopedWriter>['ports'] & {
      useAccess: (access: Uint8Array) => void; checkpointKey: KeyObject;
    }) => Engine | undefined, use: (access: Uint8Array) => void): Promise<V7OAuthResult<V7OAuthHeadRef>> => {
      const result = await fence.withCurrentWriter({ installation, pool: poolId, epoch: writer.epoch, writer: pins.signing }, async (authority) => {
        const scope = scopedWriter(pins, keys, root, independent, authority);
        let evictAccess: (() => Promise<boolean>) | undefined;
        try {
          const engine = assemble({ ...scope.ports, useAccess: scope.useAccess(use), checkpointKey: signer });
          if (!engine) return invalid();
          const next = await engine.refresh(head);
          if (!next.ok) return next;
          evictAccess = () => engine.consume(next.value);
          return await engine.consume(next.value) ? next : suspended();
        } finally {
          scope.close();
          await evictAccess?.();
        }
      });
      return result.ok ? result.value : suspended();
    };
    return ok(Object.freeze({ run }));
  } catch {
    return invalid();
  }
};
