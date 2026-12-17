import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate, type KeyObject } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import { describe, expect, it } from 'vitest';

import { openV7DataKey, sealV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import type { V7OAuthCheckpointStore } from '../adapters/crypto/v7-oauth-checkpoint.ts';
import { createV7GoogleFixtureExchange, type V7GoogleFixtureExchangeOptions } from '../adapters/google/v7-refresh.ts';
import type { V7OAuthMaterialWriter } from '../apps/executor/src/oauth-v7/material-writer.ts';
import { createV7GoogleRefresh, type V7GoogleRefreshOptions } from '../apps/executor/src/oauth-v7/refresh.ts';
import {
  parseV7OAuthRecord, v7OAuthCheckpointMatches, v7OAuthDigestBytes, v7OAuthHeadMatches, v7OAuthMaterialAad,
  v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes, v7OAuthSuccessorMatches,
  type V7OAuthCheckpoint, type V7OAuthFamilyRef, type V7OAuthGeneration, type V7OAuthGenerationAuthority, type V7OAuthHeadRef,
  type V7OAuthRecord, type V7OAuthRefreshLease, type V7OAuthResult, type V7OAuthSuccessor,
} from '../core/contract/v7-oauth.ts';
import { v7CanonicalBytes } from '../core/contract/v7-wire.ts';
import { err, ok } from '../core/domain/result.ts';
import { selfSignedCertificate } from './self-signed-certificate.ts';

const genesisSecret = 'fixture-original-refresh+/=';
const replacementSecret = 'fixture-rotated-refresh';
const accessSecret = 'fixture-quarantined-access';
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = () => randomBytes(32).toString('base64url');
const pair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const kid = (key: KeyObject) => hash(key.export({ type: 'spki', format: 'der' }));
const headFor = (record: V7OAuthGeneration | V7OAuthSuccessor) => v7OAuthMaterialHead(record, hash(v7OAuthDigestBytes(record)));
const signature = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const signed = <T extends V7OAuthRecord>(record: T, key: KeyObject): T => ({ ...record, signature: signature(key, v7OAuthSigningBytes(record)) });
const verifies = (record: V7OAuthRecord, key: KeyObject) => verify('sha256', v7OAuthSigningBytes(record),
  { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(record.signature, 'base64url'));
const familyKey = (family: V7OAuthFamilyRef) => `${family.tenantId}/${family.familyId}`;
const required = <T>(value: T | undefined): T => {
  if (value === undefined) throw new Error('Missing fixture value');
  return value;
};
const value = <T>(result: V7OAuthResult<T>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};

const keys = () => ({ owner: pair(), writer: pair(), checkpoint: pair(), executor: pair(), recovery: pair() });
type Material = V7OAuthGeneration | V7OAuthSuccessor;
type SealKeys = Pick<ReturnType<typeof keys>, 'executor' | 'recovery'>;
const emptyMaterial = ({ executor, recovery }: SealKeys): Material['body']['material'] => ({ nonce: '', sealedValue: '', recipients: [
  { purpose: 'executor-recipient', kid: kid(executor.publicKey), enc: '', wrappedKey: '' },
  { purpose: 'recovery-recipient', kid: kid(recovery.publicKey), enc: '', wrappedKey: '' },
] });
const seal = async <T extends Material>(record: T, refresh: Uint8Array, recipients: SealKeys, signer: KeyObject): Promise<T> => {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const aad = v7OAuthMaterialAad(record);
  const [executor, recovery] = record.body.material.recipients;
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const sealedValue = Buffer.concat([cipher.update(refresh), cipher.final(), cipher.getAuthTag()]).toString('base64url');
    const execWrap = await sealV7DataKey(recipients.executor.publicKey, v7OAuthRecipientInfo(record, executor.kid), aad, key);
    const recoveryWrap = await sealV7DataKey(recipients.recovery.publicKey, v7OAuthRecipientInfo(record, recovery.kid), aad, key);
    return signed({ ...record, body: { ...record.body, material: { nonce: nonce.toString('base64url'), sealedValue,
      recipients: [{ ...executor, ...execWrap }, { ...recovery, ...recoveryWrap }] } } }, signer);
  } finally {
    key.fill(0);
  }
};
const open = async (record: Material, keyPair: ReturnType<typeof pair>, recipient: Material['body']['material']['recipients'][number]) => {
  const aad = v7OAuthMaterialAad(record);
  const key = required(await openV7DataKey({ key: keyPair.privateKey, publicKey: keyPair.publicKey },
    v7OAuthRecipientInfo(record, recipient.kid), aad, recipient));
  try {
    const packed = Buffer.from(record.body.material.sealedValue, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(record.body.material.nonce, 'base64url'))
      .setAAD(aad).setAuthTag(packed.subarray(-16));
    return Buffer.concat([decipher.update(packed.subarray(0, -16)), decipher.final()]);
  } finally {
    key.fill(0);
  }
};

const createFenceAuthority = () => {
  const active = new Map<string, symbol>();
  const suspended = new Set<string>();
  return {
    held: (family: V7OAuthFamilyRef) => active.has(familyKey(family)),
    drop: (family: V7OAuthFamilyRef) => { active.delete(familyKey(family)); },
    suspended: (family: V7OAuthFamilyRef) => suspended.has(familyKey(family)),
    tryFence: (family: V7OAuthFamilyRef) => {
      const key = familyKey(family);
      if (active.has(key) || suspended.has(key)) return undefined;
      const identity = Symbol();
      active.set(key, identity);
      return { held: () => active.get(key) === identity, release: (disposition: 'keep' | 'suspend') => {
        if (disposition === 'suspend') suspended.add(key);
        if (active.get(key) === identity) active.delete(key);
      } };
    },
  };
};

const checkpointFor = (key: KeyObject, head: V7OAuthHeadRef, phase: V7OAuthCheckpoint['body']['phase']) =>
  signed({ format: 7, kind: 'oauth-checkpoint', body: { head, phase }, signature: '' }, key);
const currentPhase = { kind: 'current' } as const;
const signal = () => {
  let notify = () => {};
  const promise = new Promise<void>((resolve) => { notify = resolve; });
  return { promise, notify };
};
const paused = () => {
  const entry = signal();
  const exit = signal();
  return { entered: entry.promise, resume: exit.notify, pause: () => { entry.notify(); return exit.promise; } };
};

const custody = async (fences = createFenceAuthority(), familyId: string = randomUUID()) => {
  const identities = keys();
  const { owner, writer: writerKey, checkpoint: checkpointKey, executor, recovery } = identities;
  const binding: V7GoogleFixtureExchangeOptions['approved'] = {
    clientId: 'fixture-client', issuer: 'https://accounts.google.com', accountSubject: 'fixture-subject',
    tokenEndpoint: 'https://oauth2.googleapis.com/token', scopes: ['https://www.googleapis.com/auth/drive.file'], audience: opaque(),
  };
  const approved: V7OAuthGenerationAuthority = { ...binding, tenantId: randomUUID(), generationId: randomUUID(), familyId,
    poolId: randomUUID(), provider: 'google', ownerKid: kid(owner.publicKey),
    writer: { executorId: randomUUID(), signingKid: kid(writerKey.publicKey), epoch: 5 } };
  const genesisBytes = Buffer.from(genesisSecret);
  const generation = await seal<V7OAuthGeneration>({ format: 7, kind: 'oauth-generation', signature: '', body: {
    ...approved, revision: 1, priorDigest: null, material: emptyMaterial(identities),
  } }, genesisBytes, identities, owner.privateKey).finally(() => genesisBytes.fill(0));
  const head = headFor(generation);
  const initial = checkpointFor(checkpointKey.privateKey, head, currentPhase);
  let current = initial;
  let stored: Material = generation;
  let currentWriter = approved.writer;
  let tick: number | undefined = 100;
  let present = (checkpoint: V7OAuthCheckpoint): Uint8Array<ArrayBuffer> | undefined => v7CanonicalBytes(checkpoint);
  let material = (): Uint8Array | undefined => v7CanonicalBytes(stored);
  let cut: 'material' | 'confirmation' | undefined;
  let leases = 0;
  const resolved = new Set<string>();
  const used = new Set<string>();
  const transferred: Uint8Array[] = [];
  const consumed: string[] = [];
  const consumedBuffers: Uint8Array[] = [];
  const checkpoints: V7OAuthCheckpointStore = {
    readCurrent: (family) => Promise.resolve(familyKey(family) === familyKey(head) ? ok(structuredClone(current)) : err('conflict')),
    compareAndSwap: (expected, next) => {
      if (!expected || expected.signature !== current.signature || !v7OAuthCheckpointMatches(expected.body, current.body) ||
        !fences.held(head) || !verifies(next, checkpointKey.publicKey) || familyKey(next.body.head) !== familyKey(head)) return Promise.resolve(err('conflict'));
      current = structuredClone(next);
      return Promise.resolve(ok(undefined));
    },
  };
  const commit = async (next: V7OAuthCheckpoint) => {
    const before = current;
    if (!(await checkpoints.compareAndSwap(before, next)).ok) return false;
    const confirmed = await checkpoints.readCurrent(head);
    return confirmed.ok && confirmed.value.signature === next.signature && v7OAuthCheckpointMatches(confirmed.value.body, next.body);
  };
  const pendingFor = (lease: V7OAuthRefreshLease) => fences.held(head) &&
    v7OAuthCheckpointMatches(current.body, { head: lease.head, phase: { kind: 'pending', attemptId: lease.attemptId } });
  const writer: V7OAuthMaterialWriter = {
    async begin(expected) {
      if (!fences.held(expected) || current.body.phase.kind !== 'current' || !v7OAuthHeadMatches(current.body.head, expected) ||
        !v7OAuthHeadMatches(headFor(stored), expected)) return err('conflict');
      const attemptId = randomUUID();
      if (!await commit(checkpointFor(checkpointKey.privateKey, expected, { kind: 'pending', attemptId }))) return err('suspended');
      leases++;
      return ok({ attemptId, head: expected });
    },
    async finish(lease, outcome) {
      if (!pendingFor(lease) || used.has(lease.attemptId)) return err('conflict');
      used.add(lease.attemptId);
      if (outcome.kind === 'ambiguous' || outcome.kind === 'invalid-grant') {
        await commit(checkpointFor(checkpointKey.privateKey, lease.head, { kind: 'suspended' }));
        return err('suspended');
      }
      if (outcome.kind === 'replacement') {
        transferred.push(outcome.refresh);
        const next = await seal<V7OAuthSuccessor>({ format: 7, kind: 'oauth-successor', signature: '', body: {
          tenantId: head.tenantId, familyId, generationId: head.generationId, generationDigest: head.generationDigest,
          writer: approved.writer, revision: lease.head.revision + 1, priorDigest: lease.head.headDigest, material: emptyMaterial(identities),
        } }, outcome.refresh, identities, writerKey.privateKey);
        if (!pendingFor(lease) || !v7OAuthSuccessorMatches(generation.body, head.generationDigest, lease.head, next.body, currentWriter) ||
          headFor(stored).headDigest !== lease.head.headDigest) return err('conflict');
        stored = next;
        if (cut === 'material') return err('suspended');
      }
      const next = headFor(stored);
      if (!await commit(checkpointFor(checkpointKey.privateKey, next, currentPhase)) || cut === 'confirmation') return err('suspended');
      return ok(next);
    },
  };
  const resolveRefresh: V7GoogleFixtureExchangeOptions['resolveRefresh'] = async (lease) => {
    if (!pendingFor(lease) || resolved.has(lease.attemptId) || !v7OAuthHeadMatches(headFor(stored), lease.head)) return undefined;
    resolved.add(lease.attemptId);
    const opened = await open(stored, executor, stored.body.material.recipients[0]);
    transferred.push(opened);
    if (pendingFor(lease)) return opened;
    opened.fill(0);
    return undefined;
  };
  const options = (exchange: V7GoogleRefreshOptions['exchange']): V7GoogleRefreshOptions => ({
    generation: v7CanonicalBytes(generation), approved, recipients: { executorKid: kid(executor.publicKey), recoveryKid: kid(recovery.publicKey) },
    ownerKey: owner.publicKey, writerKey: writerKey.publicKey, checkpointKey: checkpointKey.publicKey, writer, tryFence: fences.tryFence,
    readAuthority: async (family) => {
      const latest = await checkpoints.readCurrent(family);
      if (!latest.ok) return undefined;
      const view = present(latest.value);
      return view && { checkpoint: view, latestDigest: hash(v7CanonicalBytes(latest.value)), writer: currentWriter };
    },
    readMaterial: (family) => Promise.resolve(familyKey(family) === familyKey(head) ? material() : undefined), exchange, clock: () => tick,
    useAccess: (bytes) => { consumedBuffers.push(bytes); consumed.push(hash(bytes)); },
  });
  return { identities, binding, options, writer, resolveRefresh, head, generation, initial, fences, transferred, consumed, consumedBuffers,
    leaseCount: () => leases, current: () => current, stored: () => stored, setTick: (ms: number | undefined) => { tick = ms; },
    setView: (next: typeof present) => { present = next; }, setMaterial: (next: typeof material) => { material = next; },
    setWriter: (next: typeof currentWriter) => { currentWriter = next; }, setCut: (next: typeof cut) => { cut = next; },
    setCheckpoint: (next: V7OAuthCheckpoint) => { current = next; }, checkpoints,
  };
};

const certificate = (hostname: string) => {
  const credentials = selfSignedCertificate(hostname);
  return { ...credentials, spkiSha256: kid(new X509Certificate(credentials.cert).publicKey) };
};
const proof = pair();
const validCert = certificate('oauth2.googleapis.com');
const foreignCert = certificate('wrong.invalid');

type SeenRequest = { attemptId: string; digest: string; correctRoute: boolean; client: string | null; refreshDigest: string };
type Reply = { status?: number; body?: unknown; raw?: Buffer; type?: string; badProof?: boolean; missingProof?: boolean;
  wrongAttempt?: boolean; wrongRequest?: boolean; location?: string; truncate?: boolean; stall?: boolean };
const loopback = async (credentials: typeof validCert, respond: (request: SeenRequest) => Reply | Promise<Reply>) => {
  const seen: SeenRequest[] = [];
  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
    const form = Buffer.concat(chunks);
    const parsed = new URLSearchParams(form.toString());
    const attempt = req.headers['x-ztab-attempt'];
    const incoming = { attemptId: typeof attempt === 'string' ? attempt : '', digest: hash(form),
      correctRoute: req.method === 'POST' && req.url === '/token' && req.headers.host === 'oauth2.googleapis.com' &&
        req.headers['content-type'] === 'application/x-www-form-urlencoded' && parsed.get('grant_type') === 'refresh_token' &&
        [...parsed.keys()].sort().join(',') === 'client_id,grant_type,refresh_token',
      client: parsed.get('client_id'), refreshDigest: hash(Buffer.from(parsed.get('refresh_token') ?? '')) };
    form.fill(0);
    for (const chunk of chunks) chunk.fill(0);
    seen.push(incoming);
    const reply = await respond(incoming);
    if (reply.stall) return;
    const status = reply.status ?? 200;
    const payload = reply.raw ?? Buffer.from(JSON.stringify(reply.body));
    const preimage = Buffer.concat([Buffer.from(`ztab/v7/google-refresh-fixture\n${reply.wrongAttempt ? randomUUID() : incoming.attemptId}\n${
      reply.wrongRequest ? opaque() : incoming.digest}\n${status}\n`), payload]);
    const sig = signature(reply.badProof ? pair().privateKey : proof.privateKey, preimage);
    preimage.fill(0);
    res.writeHead(status, { 'content-type': reply.type ?? 'application/json', 'content-length': payload.byteLength + (reply.truncate ? 1 : 0),
      ...(reply.missingProof ? {} : { 'x-ztab-proof': sig }), ...(reply.location ? { location: reply.location } : {}) });
    res.end(payload);
  };
  const server = createServer(credentials, (req, res) => { void handle(req, res).catch(() => { res.destroy(); }); });
  await new Promise<void>((res, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', res); });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing TLS fixture port');
  return { seen, peer: { port: address.port, ca: credentials.cert, spkiSha256: credentials.spkiSha256 },
    close: () => new Promise<void>((res, reject) => { server.close((error) => { if (error) reject(error); else res(); }); server.closeAllConnections(); }) };
};
const response = (binding: V7GoogleFixtureExchangeOptions['approved'], replacement?: string) => ({
  binding, access_token: accessSecret, token_type: 'Bearer', expires_in: 60, ...(replacement ? { refresh_token: replacement } : {}),
});

const accessOutcome = (validForMs = 1000) => ({ kind: 'access-only', access: Uint8Array.from(Buffer.from(accessSecret)), validForMs }) as const;
const replacementOutcome = () => ({ ...accessOutcome(), kind: 'replacement', refresh: Uint8Array.from(Buffer.from(replacementSecret)) }) as const;
const suspended = err('suspended');

describe('v7 fenced Google refresh', () => {
  it('uses one request under the shared family fence, and seals and independently confirms the rotated head', async () => {
    const f = await custody();
    const hold = paused();
    const finishHold = paused();
    const tls = await loopback(validCert, async (request) => {
      expect(f.current().body.phase).toEqual({ kind: 'pending', attemptId: request.attemptId });
      if (tls.seen.length === 1) await hold.pause();
      return { body: response(f.binding, tls.seen.length === 2 ? replacementSecret : undefined) };
    });
    try {
      const exchange = createV7GoogleFixtureExchange({ approved: f.binding, peer: tls.peer, proofKey: proof.publicKey, resolveRefresh: f.resolveRefresh });
      const opts = f.options(exchange);
      const p = required(createV7GoogleRefresh({ ...opts, writer: { ...opts.writer, async finish(lease, outcome) {
        const completed = await opts.writer.finish(lease, outcome);
        if (outcome.kind === 'replacement') await finishHold.pause();
        return completed;
      } } }));
      const other = required(createV7GoogleRefresh(opts));
      const first = p.refresh(f.head);
      await hold.entered;
      expect(await other.refresh(f.head)).toEqual(err('conflict'));
      expect(await p.refresh(f.head)).toEqual(err('conflict'));
      expect(await p.consume(f.head)).toBe(false);
      hold.resume();
      expect(value(await first)).toEqual(f.head);
      expect(await p.consume(f.head)).toBe(true);
      expect(f.consumed).toEqual([hash(Buffer.from(accessSecret))]);
      const second = p.refresh(f.head);
      await finishHold.entered;
      const pendingConfirmation = f.current().body.head;
      expect(await p.consume(pendingConfirmation)).toBe(false);
      finishHold.resume();
      const next = value(await second);
      expect(next).toEqual({ ...f.head, revision: 2, headDigest: headFor(f.stored()).headDigest });
      const successor = f.stored();
      expect(successor.kind).toBe('oauth-successor');
      expect(value(parseV7OAuthRecord(v7CanonicalBytes(successor)))).toEqual(successor);
      expect(verifies(successor, f.identities.writer.publicKey)).toBe(true);
      expect(value(await f.checkpoints.readCurrent(next)).body).toEqual({ head: next, phase: currentPhase });
      expect(successor.body.material.recipients.map(({ kid: id }) => id)).toEqual([kid(f.identities.executor.publicKey), kid(f.identities.recovery.publicKey)]);
      const recovered = await open(successor, f.identities.recovery, successor.body.material.recipients[1]);
      expect(hash(recovered)).toBe(hash(Buffer.from(replacementSecret)));
      recovered.fill(0);
      expect(JSON.stringify({ successor, next, checkpoint: f.current() }).includes(replacementSecret)).toBe(false);
      expect(JSON.stringify({ successor, next, checkpoint: f.current() }).includes(accessSecret)).toBe(false);
      expect(await p.consume(f.head)).toBe(false);
      expect(await p.consume(next)).toBe(true);
      f.setTick(30_100);
      expect(await p.consume(next)).toBe(false);
      expect(tls.seen).toHaveLength(2);
      expect(new Set(tls.seen.map(({ attemptId }) => attemptId)).size).toBe(2);
      expect(tls.seen.every(({ correctRoute, client, refreshDigest }) => correctRoute && client === f.binding.clientId &&
        refreshDigest === hash(Buffer.from(genesisSecret)))).toBe(true);
      expect([...f.transferred, ...f.consumedBuffers].every((bytes) => bytes.every((byte) => byte === 0))).toBe(true);
      const attempt = required(tls.seen.at(-1)).attemptId;
      expect(await opts.writer.finish({ head: f.head, attemptId: attempt }, { kind: 'access-only' })).toEqual(err('conflict'));
      expect(await f.resolveRefresh({ head: f.head, attemptId: attempt })).toBeUndefined();
    } finally {
      hold.resume();
      finishHold.resume();
      await tls.close();
    }
  });

  it('keeps tenant/family fences independent and revalidates the access-only checkpoint identity and cache lifetimes', async () => {
    const authority = createFenceAuthority();
    const a = await custody(authority);
    const b = await custody(authority, a.head.familyId);
    const hold = paused();
    const p = required(createV7GoogleRefresh(a.options(async () => { await hold.pause(); return accessOutcome(); })));
    const q = required(createV7GoogleRefresh(b.options(() => Promise.resolve(accessOutcome()))));
    const first = p.refresh(a.head);
    await hold.entered;
    try {
      expect(value(await q.refresh(b.head))).toEqual(b.head);
      expect(await q.consume(a.head)).toBe(false);
      expect(await q.consume(b.head)).toBe(true);
    } finally {
      hold.resume();
    }
    expect(value(await first)).toEqual(a.head);
    const old = a.current();
    const anotherInstance = required(createV7GoogleRefresh(a.options(() => Promise.resolve(accessOutcome()))));
    expect(value(await anotherInstance.refresh(a.head))).toEqual(a.head);
    expect(a.current().signature).not.toEqual(old.signature);
    expect(await p.consume(a.head)).toBe(false);
    expect(await anotherInstance.consume(a.head)).toBe(true);
    a.setTick(1100);
    expect(await anotherInstance.consume(a.head)).toBe(false);
  });

  it('rejects incorrect generation records, signature pins and approval bindings before touching authority', async () => {
    const f = await custody();
    const opts = f.options(() => Promise.resolve(accessOutcome()));
    for (const change of [
      { generation: new Uint8Array() }, { generation: v7CanonicalBytes(f.initial) },
      { ownerKey: f.identities.owner.privateKey }, { ownerKey: pair().publicKey }, { writerKey: pair().privateKey },
      { writerKey: pair().publicKey }, { checkpointKey: pair().privateKey }, { checkpointKey: opts.writerKey },
      { recipients: { ...opts.recipients, recoveryKid: opaque() } }, { approved: { ...opts.approved, audience: opaque() } },
      { approved: Object.assign({}, opts.approved, { tokenEndpoint: 'https://wrong.invalid/token' }) },
      { generation: v7CanonicalBytes(signed(f.generation, pair().privateKey)) },
    ]) expect(createV7GoogleRefresh({ ...opts, ...change })).toBeUndefined();
    expect(f.leaseCount()).toBe(0);
  });

  it('rejects altered exact-head fields, signed rollback and fork, and mismatched live writer identity before dispatch', async () => {
    const f = await custody();
    let exchanges = 0;
    const p = required(createV7GoogleRefresh(f.options(() => { exchanges++; return Promise.resolve(accessOutcome()); })));
    for (const change of [{ revision: 0 }, { tenantId: randomUUID() }, { familyId: randomUUID() }, { generationId: randomUUID() },
      { generationDigest: opaque() }, { writerEpoch: 1 }]) expect(await p.refresh({ ...f.head, ...change })).toEqual(err('invalid'));
    expect(await p.refresh({ ...f.head, revision: 2, headDigest: opaque() })).toEqual(suspended);
    for (const change of [{ executorId: randomUUID() }, { signingKid: opaque() }, { epoch: 1 }]) {
      f.setWriter({ ...f.generation.body.writer, ...change });
      expect(await p.refresh(f.head)).toEqual(suspended);
    }
    f.setWriter(f.generation.body.writer);
    for (const material of [undefined, new Uint8Array(), v7CanonicalBytes(f.initial), v7CanonicalBytes(signed(f.generation, pair().privateKey))]) {
      f.setMaterial(() => material);
      expect(await p.refresh(f.head)).toEqual(suspended);
    }
    f.setMaterial(() => v7CanonicalBytes(f.stored()));
    for (const checkpoint of [undefined, new Uint8Array(), v7CanonicalBytes(f.generation),
      v7CanonicalBytes(signed(f.initial, pair().privateKey)),
      v7CanonicalBytes(checkpointFor(f.identities.checkpoint.privateKey, f.head, { kind: 'pending', attemptId: randomUUID() })),
      v7CanonicalBytes(checkpointFor(f.identities.checkpoint.privateKey, f.head, currentPhase))]) {
      f.setView(() => checkpoint);
      expect(await p.refresh(f.head)).toEqual(suspended);
    }
    expect(f.leaseCount()).toBe(0);
    expect(exchanges).toBe(0);
    f.setView((checkpoint) => v7CanonicalBytes(checkpoint));
    const rotating = required(createV7GoogleRefresh(f.options(() => Promise.resolve(replacementOutcome()))));
    const next = value(await rotating.refresh(f.head));
    expect(value(await p.refresh(next))).toEqual(next);
    const stored = f.stored();
    if (stored.kind !== 'oauth-successor') throw new Error('Missing fixture successor');
    const fork = signed({ ...stored, body: { ...stored.body, priorDigest: opaque() } }, f.identities.writer.privateKey);
    f.setMaterial(() => v7CanonicalBytes(fork));
    expect(await p.refresh(next)).toEqual(suspended);
    expect(await p.consume(next)).toBe(false);
    f.setMaterial(() => v7CanonicalBytes(f.generation));
    expect(await p.refresh(next)).toEqual(suspended);
    expect(exchanges).toBe(1);
  });

  it.each(['begin-error', 'wrong-lease', 'missing-lease', 'missing-pending', 'pending-expired', 'pending-clock', 'pending-fence'] as const)(
    'blocks exchange when the pending reservation is uncertain: %s', async (failure) => {
      const f = await custody();
      let exchanges = 0;
      if (failure === 'missing-pending') f.setView((checkpoint) => v7CanonicalBytes(checkpoint.body.phase.kind === 'pending' ? f.initial : checkpoint));
      const opts = f.options(() => { exchanges++; return Promise.resolve(accessOutcome()); });
      const writer: V7OAuthMaterialWriter = { ...f.writer, async begin(head) {
        switch (failure) {
          case 'begin-error': return err('conflict');
          case 'pending-expired': f.setTick(30_100); break;
          case 'pending-clock': f.setTick(undefined); break;
          case 'pending-fence': f.fences.drop(head); break;
        }
        const result = await f.writer.begin(head);
        if (result.ok && failure === 'wrong-lease') return ok({ ...result.value, head: { ...head, headDigest: opaque(), revision: 2 } });
        if (result.ok && failure === 'missing-lease') return ok({ ...result.value, attemptId: '' });
        return result;
      } };
      const p = required(createV7GoogleRefresh({ ...opts, writer }));
      expect(await p.refresh(f.head)).toEqual(suspended);
      expect(await p.consume(f.head)).toBe(false);
      expect(f.fences.suspended(f.head)).toBe(true);
      expect(exchanges).toBe(0);
    });

  it.each(['lost-reply', 'invalid-grant', 'ambiguous', 'bad-outcome', 'lost-fence', 'expired', 'rollback-clock', 'uncertain-clock',
    'finish-throw', 'unconfirmed-cas', 'wrong-finish', 'invalid-finish', 'stale-current', 'unchanged-receipt', 'late-confirm',
    'bogus-successor', 'bogus-writer-signature', 'cut-material', 'cut-confirmation'] as const)(
    'withholds access and does not retry after %s', async (failure) => {
      const f = await custody();
      const outcome = replacementOutcome();
      let exchanges = 0;
      if (failure === 'cut-material') f.setCut('material');
      if (failure === 'cut-confirmation') f.setCut('confirmation');
      const opts = f.options((_lease, _binding, canDispatch) => {
        exchanges++;
        switch (failure) {
          case 'lost-reply': return Promise.reject(new Error('fixture transport disconnected'));
          case 'invalid-grant': return Promise.resolve({ kind: 'invalid-grant' });
          case 'ambiguous': return Promise.resolve({ kind: 'ambiguous' });
          case 'bad-outcome': return Promise.resolve({ ...outcome, validForMs: -1 });
          case 'lost-fence': f.fences.drop(f.head); expect(canDispatch()).toBe(false); break;
          case 'expired': f.setTick(30_100); expect(canDispatch()).toBe(false); break;
          case 'rollback-clock': f.setTick(99); break;
          case 'uncertain-clock': f.setTick(undefined); expect(canDispatch()).toBe(false); break;
          case 'wrong-finish':
          case 'unchanged-receipt': return Promise.resolve(accessOutcome());
        }
        return Promise.resolve(outcome);
      });
      const writer: V7OAuthMaterialWriter = { ...f.writer, async finish(lease, result) {
        if (failure === 'finish-throw') throw new Error('fixture commit interrupted');
        const committed = await f.writer.finish(lease, result);
        if (!committed.ok) return committed;
        switch (failure) {
          case 'wrong-finish': return ok({ ...committed.value, headDigest: opaque(), revision: 2 });
          case 'invalid-finish': return ok({ ...committed.value, generationId: randomUUID() });
          case 'unconfirmed-cas': return ok(lease.head);
          case 'unchanged-receipt': f.setCheckpoint(f.initial); break;
          case 'stale-current': f.setView(() => v7CanonicalBytes(f.initial)); break;
          case 'late-confirm': f.setTick(30_100); break;
          case 'bogus-successor':
          case 'bogus-writer-signature': {
            const candidate = f.stored();
            if (candidate.kind !== 'oauth-successor') throw new Error('Missing fixture successor');
            const fork = failure === 'bogus-successor'
              ? signed({ ...candidate, body: { ...candidate.body, priorDigest: opaque() } }, f.identities.writer.privateKey)
              : signed(candidate, pair().privateKey);
            const head = headFor(fork);
            f.setMaterial(() => v7CanonicalBytes(fork));
            f.setCheckpoint(checkpointFor(f.identities.checkpoint.privateKey, head, currentPhase));
            return ok(head);
          }
        }
        return committed;
      } };
      const p = required(createV7GoogleRefresh({ ...opts, writer }));
      expect(await p.refresh(f.head)).toEqual(suspended);
      const next = headFor(f.stored());
      expect(await p.consume(next)).toBe(false);
      expect(f.fences.suspended(f.head)).toBe(true);
      const restarted = required(createV7GoogleRefresh(opts));
      expect((await restarted.refresh(next)).ok).toBe(false);
      expect(exchanges).toBe(1);
      expect(f.consumed).toEqual([]);
      if (['bad-outcome', 'lost-fence', 'expired', 'rollback-clock', 'uncertain-clock', 'finish-throw', 'cut-material'].includes(failure)) {
        expect(outcome.access.every((byte) => byte === 0)).toBe(true);
        expect(outcome.refresh.every((byte) => byte === 0)).toBe(true);
      }
    });

  it('does not re-exchange a durably pending lease after an abandoned fence, even before quarantine', async () => {
    const f = await custody();
    const fence = required(f.fences.tryFence(f.head));
    const lease = value(await f.writer.begin(f.head));
    expect(await f.resolveRefresh({ ...lease, attemptId: randomUUID() })).toBeUndefined();
    expect(await f.writer.finish({ ...lease, attemptId: randomUUID() }, { kind: 'access-only' })).toEqual(err('conflict'));
    const resolved = required(await f.resolveRefresh(lease));
    try {
      expect(hash(resolved)).toBe(hash(Buffer.from(genesisSecret)));
      expect(await f.resolveRefresh(lease)).toBeUndefined();
    } finally {
      resolved.fill(0);
    }
    f.fences.drop(f.head);
    expect(fence.held()).toBe(false);
    let exchanges = 0;
    const restarted = required(createV7GoogleRefresh(f.options(() => { exchanges++; return Promise.resolve(accessOutcome()); })));
    expect(await restarted.refresh(f.head)).toEqual(suspended);
    expect(f.current().body.phase).toEqual({ kind: 'pending', attemptId: lease.attemptId });
    expect(exchanges).toBe(0);
  });

  it('evicts cached bytes when the family fence is unavailable during consumption', async () => {
    const f = await custody();
    const hold = paused();
    const opts = f.options(() => Promise.resolve(accessOutcome()));
    let delay = false;
    const p = required(createV7GoogleRefresh({ ...opts, readAuthority: async (family) => {
      if (delay) await hold.pause();
      return opts.readAuthority(family);
    } }));
    expect(value(await p.refresh(f.head))).toEqual(f.head);
    delay = true;
    const first = p.consume(f.head);
    await hold.entered;
    try {
      expect(await p.consume(f.head)).toBe(false);
    } finally {
      hold.resume();
    }
    expect(await first).toBe(false);
    expect(f.consumed).toEqual([]);
  });

  it('fails closed on absent or uncertain clock, throws at the private sink, and provider expiry during confirmation', async () => {
    const f = await custody();
    const opts = f.options(() => Promise.resolve(accessOutcome()));
    const p = required(createV7GoogleRefresh(opts));
    for (const t of [undefined, NaN, Number.MAX_SAFE_INTEGER]) {
      f.setTick(t);
      expect(await p.refresh(f.head)).toEqual(suspended);
    }
    f.setTick(100);
    expect(value(await p.refresh(f.head))).toEqual(f.head);
    f.setTick(undefined);
    expect(await p.consume(f.head)).toBe(false);
    f.setTick(100);
    expect(await p.consume(f.head)).toBe(false);
    let seen: Uint8Array | undefined;
    const sink = required(createV7GoogleRefresh({ ...opts, useAccess: (bytes) => { seen = bytes; throw new Error('fixture sink failed'); } }));
    expect(value(await sink.refresh(f.head))).toEqual(f.head);
    expect(await sink.consume(f.head)).toBe(false);
    expect(required(seen).every((byte) => byte === 0)).toBe(true);
    expect(await sink.consume(f.head)).toBe(false);
    const late = required(createV7GoogleRefresh({ ...opts, writer: { ...opts.writer, async finish(lease, outcome) {
      const reply = await opts.writer.finish(lease, outcome);
      f.setTick(1100);
      return reply;
    } } }));
    expect(value(await late.refresh(f.head))).toEqual(f.head);
    expect(await late.consume(f.head)).toBe(false);
  });
});

describe('v7 Google fixture transport', () => {
  it('only emits a request after CA, hostname, SPKI and the live dispatch fence all agree', async () => {
    const f = await custody();
    const valid = await loopback(validCert, () => ({ body: response(f.binding) }));
    const foreign = await loopback(foreignCert, () => ({ body: response(f.binding) }));
    try {
      const lease = { head: f.head, attemptId: randomUUID() };
      let revoke = false;
      let interrupt = false;
      for (const [peer, dispatch] of [[{ ...valid.peer, ca: foreignCert.cert }, () => true],
        [foreign.peer, () => true], [{ ...valid.peer, spkiSha256: opaque() }, () => true], [valid.peer, () => false],
        [valid.peer, () => { if (revoke) return false; revoke = true; return true; }],
        [valid.peer, () => { if (interrupt) throw new Error('fixture fence failed'); interrupt = true; return true; }]] as const) {
        const refresh = Buffer.from(genesisSecret);
        const exchange = createV7GoogleFixtureExchange({ approved: f.binding, peer, proofKey: proof.publicKey, resolveRefresh: () => Promise.resolve(refresh) });
        expect(await exchange(lease, f.binding, dispatch)).toEqual({ kind: 'ambiguous' });
        expect(refresh.every((byte) => byte === 0)).toBe(true);
      }
      expect(valid.seen).toEqual([]);
      expect(foreign.seen).toEqual([]);
    } finally {
      await valid.close();
      await foreign.close();
    }
  });

  it('refuses a malformed lease, different approved binding, absent or invalid refresh material, and bad pin input', async () => {
    const f = await custody();
    const tls = await loopback(validCert, () => ({ body: response(f.binding) }));
    try {
      const lease = { head: f.head, attemptId: randomUUID() };
      let calls = 0;
      let material: Uint8Array | undefined;
      const opts: V7GoogleFixtureExchangeOptions = { approved: f.binding, peer: tls.peer, proofKey: proof.publicKey,
        resolveRefresh: () => { calls++; return Promise.resolve(material); } };
      expect(() => createV7GoogleFixtureExchange({ ...opts, proofKey: proof.privateKey })).toThrow('Invalid fixture proof key');
      expect(() => createV7GoogleFixtureExchange({ ...opts, peer: { ...tls.peer, port: 0 } })).toThrow();
      const exchange = createV7GoogleFixtureExchange(opts);
      const allowed = () => true;
      expect(await exchange({ ...lease, attemptId: '' }, f.binding, allowed)).toEqual({ kind: 'ambiguous' });
      expect(await exchange(lease, { ...f.binding, scopes: ['z', 'a'] }, allowed)).toEqual({ kind: 'ambiguous' });
      expect(await exchange(lease, { ...f.binding, clientId: 'other-fixture-client' }, allowed)).toEqual({ kind: 'ambiguous' });
      expect(calls).toBe(0);
      for (const bytes of [undefined, Buffer.from([]), Buffer.from([255]), Buffer.alloc(8193, 42), Buffer.alloc(8192, 126)]) {
        material = bytes;
        expect(await exchange(lease, f.binding, allowed)).toEqual({ kind: 'ambiguous' });
        expect(bytes?.every((byte) => byte === 0) ?? true).toBe(true);
      }
      expect(calls).toBe(5);
      expect(tls.seen).toHaveLength(0);
    } finally {
      await tls.close();
    }
  });

  it('does not redirect, retry, or accept unbound, unauthenticated, malformed or oversized replies', async () => {
    const f = await custody();
    let reply: Reply;
    const redirect = await loopback(validCert, () => ({ body: response(f.binding) }));
    const tls = await loopback(validCert, () => reply);
    try {
      const exchange = createV7GoogleFixtureExchange({ approved: f.binding, peer: tls.peer, proofKey: proof.publicKey,
        resolveRefresh: () => Promise.resolve(Buffer.from(genesisSecret)) });
      const base = { body: response(f.binding) };
      const bad: Reply[] = [
        { ...base, status: 302, location: `https://127.0.0.1:${redirect.peer.port}/token` },
        { ...base, type: 'text/plain' }, { ...base, badProof: true }, { ...base, missingProof: true },
        { ...base, wrongAttempt: true }, { ...base, wrongRequest: true }, { ...base, truncate: true }, { ...base, stall: true },
        { raw: Buffer.from('{"oops":') }, { raw: Buffer.alloc(33 * 1024, 97) },
        { body: { ...base.body, refresh_token: '' } }, { body: { ...base.body, expires_in: 0 } },
        { body: { ...base.body, extra: true } }, { status: 400, body: { error: 'invalid_grant' } },
        { status: 400, body: { binding: { ...f.binding, accountSubject: 'foreign' }, error: 'invalid_grant' } },
        ...[{ clientId: 'foreign' }, { issuer: 'https://issuer.invalid' }, { accountSubject: 'foreign' }, { audience: opaque() },
          { tokenEndpoint: 'https://redirect.invalid/token' }, { scopes: ['other'] }, { scopes: ['a', 'b'] }]
          .map((fields) => ({ body: { ...base.body, binding: { ...f.binding, ...fields } } })),
      ];
      for (const [index, invalidReply] of bad.entries()) {
        reply = invalidReply;
        expect(await exchange({ head: f.head, attemptId: randomUUID() }, f.binding, () => true)).toEqual({ kind: 'ambiguous' });
        expect(tls.seen).toHaveLength(index + 1);
      }
      reply = { status: 400, body: { binding: f.binding, error: 'invalid_grant' } };
      expect(await exchange({ head: f.head, attemptId: randomUUID() }, f.binding, () => true)).toEqual({ kind: 'invalid-grant' });
      expect(tls.seen).toHaveLength(bad.length + 1);
      expect(redirect.seen).toEqual([]);
    } finally {
      await tls.close();
      await redirect.close();
    }
  }, 15_000);
});
