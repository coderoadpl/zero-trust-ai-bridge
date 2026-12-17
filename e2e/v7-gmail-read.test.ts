import { spawn, spawnSync } from 'node:child_process';
import { createCipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

import { expect, it } from 'vitest';
import { z } from 'zod';

import { v7Digest } from '#adapters/crypto/v7-credentials.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { openV7DataKey, sealV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import type { SecureEnclaveProvider } from '#adapters/crypto/v7-key-store/macos/backend.ts';
import { publishV7Bytes, readV7File, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7OAuthCheckpointStore, createV7OAuthWriter } from '#adapters/crypto/v7-oauth-writer.ts';
import { createV7GmailMetadataRead } from '#adapters/google/v7-gmail/metadata-read.ts';
import { v7OAuthDigestBytes, v7OAuthMaterialAad, v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes,
  type V7OAuthGenerationAuthority, type V7OAuthHeadRef } from '#core/contract/v7-oauth.ts';
import { v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { createV7GoogleRefresh, type V7GoogleRefreshOptions } from '../apps/executor/src/oauth-v7/refresh.ts';
import { createV7FixtureAuthority } from '../scripts/v7-fixture-provider.ts';
import { produceV7GmailRehearsal, validateV7GmailRehearsal } from '../scripts/v7-google-evidence/gmail/rehearsal.ts';

const start = 1_744_000_000_000;
const scope = 'https://www.googleapis.com/auth/gmail.metadata';
const drive = 'https://www.googleapis.com/auth/drive.file';
const messageId = 'synthetic-selected-message-7f';
const labelId = 'synthetic-selected-label-9e';
const refreshCanary = 'fixture-original-refresh-secret';
const replacementCanary = 'fixture-replacement-refresh-secret';
const accessCanary = 'fixture-gmail-access-secret';
const wrongId = 'fixture-different-message';
const header = 'fixture-private-header';
const body = 'fixture-private-body';
const snippet = 'fixture-private-snippet';
const callbackCode = 'fixture-callback-code';
const target = `/gmail/v1/users/me/messages/${messageId}?format=metadata&fields=id,labelIds`;
const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const fingerprint = (record: unknown) => hash(v7CanonicalBytes(record));
const digest = () => encode(randomBytes(32));
const format = { dsaEncoding: 'ieee-p1363' } as const;
const refused = { ok: false, error: { code: 'approval_invalid', message: 'Gmail metadata read refused' } };
const validated = { ok: true, value: { status: 'validated' } };
const spendSchema = z.strictObject({ approvalId: z.uuid(), digest: v7DigestSchema });
const portPair = z.tuple([z.int().min(1024).max(65_535), z.int().min(1024).max(65_535)]);
const unavailable = () => Promise.reject(new Error('Outside the synthetic Gmail fixture'));
const preimage = (kind: string, referent: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, referent, body]);

function value<T>(result: Result<T, unknown>) {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
}

function keypair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const kid = hash(der);
  return { privateKey, publicKey, handle: { id: `${randomUUID()}.${kid}`, kid, spki: encode(der) } };
}

type Key = ReturnType<typeof keypair>;
type Binding = Parameters<SecureEnclaveProvider['perform']>[0]['binding'];
type Ports = Parameters<typeof createV7GmailMetadataRead>[2];
type AuthorityHead = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
const signature = (key: Key, bytes: Uint8Array) => encode(sign('sha256', bytes, { key: key.privateKey, ...format }));
const binding = (uid: number, installationId: string = randomUUID()): Binding => ({ installationId, uid, deviceId: randomUUID(), accessGroup: 'TEAM.io.ztab.gmail.fixture' });

function native(tenantId: string, seat: Binding, keys: Key[]): SecureEnclaveProvider {
  return { async perform(operation) {
    expect(operation.binding).toEqual(seat);
    expect(operation.scope.tenantId).toBe(tenantId);
    if (operation.operation === 'create') return err('operation_refused');
    const key = keys.find(({ handle }) => handle.id === operation.id);
    if (!key) return err('lost_handle');
    if (operation.operation === 'describe') return ok({ ...key.handle, binding: seat, scope: operation.scope, provenance: 'secure-enclave' });
    if (operation.operation === 'sign') return ok(sign('sha256', operation.bytes, { key: key.privateKey, ...format }));
    const { info, aad, enc, wrappedKey } = operation.input;
    const clear = await openV7DataKey({ key: key.privateKey, publicKey: key.publicKey }, info, aad, { enc: encode(enc), wrappedKey: encode(wrappedKey) });
    return clear ? ok(clear) : err('operation_refused');
  } };
}

async function directory(root: string, name: string) {
  const path = join(root, name);
  await mkdir(path, { mode: 0o700 });
  return path;
}

async function seal(approved: V7OAuthGenerationAuthority, owner: Key, executor: Key, recovery: Key) {
  const header = { ...approved, revision: 1, priorDigest: null } as const;
  const first = { purpose: 'executor-recipient', kid: executor.handle.kid } as const;
  const second = { purpose: 'recovery-recipient', kid: recovery.handle.kid } as const;
  const context = { kind: 'oauth-generation', body: { ...header, material: { recipients: [first, second] } } } satisfies Parameters<typeof v7OAuthMaterialAad>[0];
  const aad = v7OAuthMaterialAad(context);
  const secret = randomBytes(32);
  const clear = Buffer.from(refreshCanary);
  try {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', secret, nonce).setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(clear), cipher.final(), cipher.getAuthTag()]);
    const wrap = (key: Key) => sealV7DataKey(key.publicKey, v7OAuthRecipientInfo(context, key.handle.kid), aad, secret);
    const unsigned = { format: 7, kind: 'oauth-generation', body: { ...header, material: { nonce: encode(nonce), sealedValue: encode(ciphertext),
      recipients: [{ ...first, ...await wrap(executor) }, { ...second, ...await wrap(recovery) }] } } } satisfies Omit<Parameters<typeof v7OAuthSigningBytes>[0], 'signature'>;
    const record = { ...unsigned, signature: signature(owner, v7OAuthSigningBytes(unsigned)) } as const;
    return { record, wire: v7CanonicalBytes(record), genesis: v7OAuthMaterialHead(record, hash(v7OAuthDigestBytes(record))) };
  } finally {
    secret.fill(0);
    clear.fill(0);
  }
}

const peerProcess = String.raw`
const { createServer } = require('node:https');
const { readFileSync, appendFileSync } = require('node:fs');
const { join } = require('node:path');
const [root, access, id, label, other, header, body, snippet] = process.argv.slice(1);
const listen = (peer) => new Promise(resolve => {
  const server = createServer({ cert: readFileSync(join(root, peer + '.pem')), key: readFileSync(join(root, peer + '.key')) }, (req, res) => {
    appendFileSync(join(root, peer + '.calls'), JSON.stringify({ method: req.method, target: req.url, bearer: req.headers.authorization === 'Bearer ' + access }) + '\n');
    const mode = JSON.parse(readFileSync(join(root, 'mode'), 'utf8'));
    const exact = { id, labelIds: [label] };
    const alternatives = { race: { id, labelIds: ['other-label'] }, wrongId: { id: other, labelIds: [label] },
      extra: { ...exact, payload: { headers: [header], body }, snippet }, oversized: { id, labelIds: Array(129).fill(label) },
      invalidId: { id: '../other', labelIds: [label] } };
    res.end(JSON.stringify(alternatives[mode] || exact));
  });
  server.on('connection', () => appendFileSync(join(root, peer + '.connections'), '1'));
  server.listen(0, '127.0.0.1', () => resolve(server.address().port));
});
Promise.all(['intended', 'wrong'].map(listen)).then(ports => process.stdout.write(JSON.stringify(ports) + '\n'));
`;

const peerClient = String.raw`
const { readFileSync } = require('node:fs');
const { request } = require('node:https');
const { checkServerIdentity } = require('node:tls');
const { createHash, X509Certificate } = require('node:crypto');
const { port, ca, name, pin, target, method, access } = JSON.parse(readFileSync(0, 'utf8'));
const req = request({ host: '127.0.0.1', port, ca, servername: name, agent: false, method, path: target,
  rejectUnauthorized: true, checkServerIdentity: (_, presented) => {
    const der = new X509Certificate(presented.raw).publicKey.export({ format: 'der', type: 'spki' });
    return checkServerIdentity(name, presented) || (createHash('sha256').update(der).digest('base64url') !== pin ? new Error('Unpinned peer') : undefined);
  }, headers: { authorization: 'Bearer ' + access } }, res => { if (res.statusCode === 200) res.pipe(process.stdout); else req.destroy(); });
req.setTimeout(1500, () => req.destroy(new Error('Fixture timed out')));
req.on('error', () => { process.exitCode = 1; });
req.end();
`;

async function withPeers(root: string, test: (peer: Peer) => Promise<void>) {
  const dir = await directory(root, 'loopback');
  const peers = ['intended', 'wrong'] as const;
  const ca = await createV7FixtureAuthority(join(dir, 'ca'), v7FixturePeerName);
  const intendedLeaf = await ca.leaf('intended');
  const wrongLeaf = await ca.leaf('other');
  for (const [name, leaf] of [[peers[0], intendedLeaf], [peers[1], wrongLeaf]] as const) {
    await writeV7BytesExclusive(join(dir, `${name}.key`), leaf.key);
    await writeV7BytesExclusive(join(dir, `${name}.pem`), leaf.cert);
    await writeV7BytesExclusive(join(dir, `${name}.calls`), new Uint8Array());
    await writeV7BytesExclusive(join(dir, `${name}.connections`), new Uint8Array());
  }
  const setMode = async (mode: string) => {
    value(await writeV7File(dir, 'mode', mode));
  };
  await setMode('exact');
  const child = spawn(process.execPath, ['-e', peerProcess, dir, accessCanary, messageId, labelId, wrongId, header, body, snippet],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  try {
    const line = await Promise.race([once(lines, 'line').then(([text]: unknown[]) => text), closed.then(() => undefined)]);
    const [intended, wrong] = portPair.parse(JSON.parse(z.string().parse(line)));
    const pin = intendedLeaf.spki;
    const calls = async (name: typeof peers[number]) => (await readFile(join(dir, `${name}.calls`), 'utf8')).split('\n').filter(Boolean).map((text): unknown => JSON.parse(text));
    const connections = async (name: typeof peers[number]) => (await readFile(join(dir, `${name}.connections`))).byteLength;
    await test({ pin, setMode, calls, connections,
      get: (access, request, wrongPeer) => {
        expect(request.destination).toBe(pin);
        const client = spawnSync(process.execPath, ['-e', peerClient], { timeout: 2500, maxBuffer: 16_384,
          input: JSON.stringify({ port: wrongPeer ? wrong : intended, ca: intendedLeaf.ca, name: v7FixturePeerName,
            pin, target: request.target, method: request.method, access: Buffer.from(access).toString() }) });
        if (client.status !== 0) throw new Error('Fixture transport refused');
        return client.stdout;
      } });
  } finally {
    lines.close();
    child.kill();
    await closed;
  }
}

type Peer = { pin: string; setMode(mode: string): Promise<void>; calls(name: 'intended' | 'wrong'): Promise<unknown[]>;
  connections(name: 'intended' | 'wrong'): Promise<number>;
  get(access: Uint8Array, request: Readonly<{ destination: string; target: string; method: 'GET' }>, wrongPeer: boolean): Uint8Array };

function capture(value: unknown) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  const privateValues = [refreshCanary, replacementCanary, accessCanary, callbackCode, messageId, labelId, wrongId, header, body, snippet];
  for (const canary of privateValues) {
    expect(serialized).not.toContain(canary);
    expect(serialized).not.toContain(encode(Buffer.from(canary)));
  }
  return 0;
}

async function custody(root: string, destination: string) {
  const noChange = (): void => undefined;
  const state = { now: start, active: true, wrongPeer: false, callback: 'not-run', refreshes: 0, afterRefresh: noChange, afterGet: noChange };
  const tenantId = randomUUID();
  const pool = randomUUID();
  const writerSeat = binding(603);
  const owner = keypair();
  const signing = keypair();
  const executor = keypair();
  const recovery = keypair();
  const checkpoint = keypair();
  const observer = keypair();
  const writerId = randomUUID();
  const desktop = { type: 'desktop', clientId: 'synthetic-gmail-desktop.apps.example.invalid', redirect: 'http://127.0.0.1/gmail/callback' };
  const accountPin = 'independently-expected-gmail-account';
  const identity = { clientId: desktop.clientId, accountSubject: accountPin, audience: digest(), scopes: [scope] };
  const approved: V7OAuthGenerationAuthority = { ...identity, provider: 'google', issuer: 'https://accounts.google.com',
    tokenEndpoint: 'https://oauth2.googleapis.com/token', tenantId, poolId: pool, familyId: randomUUID(), generationId: randomUUID(),
    ownerKid: owner.handle.kid, writer: { executorId: writerId, signingKid: signing.handle.kid, epoch: 5 } };
  const takeCallback = (input: unknown) => {
    const exchange = z.strictObject({ desktop: z.literal(desktop.clientId), state: z.literal(approved.generationId), code: z.literal(callbackCode),
      account: z.literal(accountPin) });
    if (exchange.safeParse(input).success) return { status: 'synthetic-approved' };
    return { status: 'refused' };
  };
  const callbackInput = { desktop: desktop.clientId, state: approved.generationId, code: callbackCode, account: accountPin };
  expect(takeCallback({ ...callbackInput, account: 'different-account' })).toEqual({ status: 'refused' });
  const callback = takeCallback(callbackInput);
  state.callback = callback.status;
  expect(callback).toEqual({ status: 'synthetic-approved' });
  const material = await seal(approved, owner, executor, recovery);
  const { genesis } = material;
  const generation = { tenantId, familyId: genesis.familyId, generationId: genesis.generationId, generationDigest: genesis.generationDigest, writerEpoch: genesis.writerEpoch };
  const family = { tenantId, familyId: genesis.familyId };
  const pins = { plane: 'synthetic', identity, generation, owner: owner.handle.spki, destination };
  const writerDirectory = await directory(root, 'writer');
  const retained = await directory(root, 'independent-oauth');
  const spends = await directory(root, 'independent-spends');
  await writeV7BytesExclusive(join(writerDirectory, 'oauth-material.json'), material.wire);
  const custodyPins = { directory: retained, principal: randomUUID(), storageDomain: randomUUID(), binding: binding(604, writerSeat.installationId) };
  const openCheckpoint = () => value(createV7OAuthCheckpointStore({ ...custodyPins, genesis, signer: checkpoint.handle.spki, signingHandle: checkpoint.handle.id },
    native(tenantId, custodyPins.binding, [checkpoint]), (actual) => Promise.resolve(actual.directory === retained && actual.storageDomain === custodyPins.storageDomain)));
  const initial = { format: 7, kind: 'oauth-checkpoint', body: { head: genesis, phase: { kind: 'current' } } } as const;
  value(await openCheckpoint().compareAndSwap(null, { ...initial, signature: signature(checkpoint, v7OAuthSigningBytes(initial)) }));
  const authorityScope = { installation: writerSeat.installationId, rootGeneration: 1, pool };
  const roles = { executor: executor.handle.spki, writer: signing.handle.spki };
  const authDir = await directory(root, 'fence');
  const authorityHead: AuthorityHead = { sequence: 1, previous: null, clockFloor: start, roles, scope: authorityScope, epoch: approved.writer.epoch,
    policy: digest(), namespace: digest(), retireAfter: start + 60_001, retiredKeys: [], jobs: [], receipts: [],
    journal: { watermark: 0, spent: 0, digest: digest() }, restore: null,
    lease: { issuedAt: start, expiresAt: start + 60_000, credentialExpiresAt: start + 60_000, certificateExpiresAt: start + 60_000,
      policyExpiresAt: start + 60_000, drainMs: 1, agent: keypair().handle.spki, grant: digest() } };
  const authorityBytes = preimage('authority-head', authorityScope.installation, authorityHead);
  const authorityRecord = v7CanonicalBytes({ format: 7, kind: 'authority-head', body: authorityHead, signature: signature(owner, authorityBytes),
    writerSignature: signature(signing, authorityBytes) });
  for (const name of ['local', 'owner', 'independent']) await writeV7BytesExclusive(join(authDir, name), authorityRecord);
  const observe = async (source: 'owner' | 'independent', nonce: string, key: Key) => ({ signed: await readFile(join(authDir, source)),
    signature: signature(key, preimage(`authority-observed-${source}`, authorityScope.installation,
      { nonce, scope: authorityScope, checkpoint: v7Digest('authority-head', authorityHead) })) });
  const fence = () => value(createV7AuthorityFence({ scope: authorityScope, localRoles: roles, owner: owner.handle.spki, independent: observer.handle.spki }, {
    withExclusivePoolAuthority: (job) => withV7Lock(authDir, job), readLocalCheckpoint: () => readFile(join(authDir, 'local')),
    readOwnerAuthenticatedLatest: (nonce) => observe('owner', nonce, owner), readIndependentOwnerCopy: (nonce) => observe('independent', nonce, observer),
    confirmActiveRoleSeat: () => Promise.resolve(state.active), trustedNow: () => state.now,
    readDurableClockFloor: async () => value(await readV7File(join(authDir, 'clock'), z.int())) ?? 0,
    raiseDurableClockFloor: async (floor) => (await writeV7File(authDir, 'clock', floor)).ok,
    signExactSuccessor: unavailable, compareAndSwapDurableCheckpoints: unavailable, stopRolesDirectly: unavailable,
    runBoundedApprovedEffect: unavailable, readStoredSealedReceipt: unavailable,
    restore: { confirmCleanIsolatedSeat: unavailable, authenticateOfflineMaterials: unavailable, stageWithoutIngressOrWorkers: unavailable,
      openOnlyAtCheckpoint: unavailable },
  }));
  const currentWriter = { installation: writerSeat.installationId, pool, epoch: approved.writer.epoch, writer: signing.handle.spki };
  const live = (head: V7OAuthHeadRef) => ({ state: state.active ? 'active' : 'revoked', head, identity, destination, now: state.now });
  const readCurrent: Ports['readCurrent'] = async () => {
    const result = await fence().withCurrentWriter(currentWriter, async (lease) => {
      const current = await openCheckpoint().readCurrent(family);
      if (!current.ok || current.value.body.phase.kind !== 'current' || !(await lease.check()).ok) return undefined;
      return live(current.value.body.head);
    });
    return result.ok ? result.value : undefined;
  };
  const readSpend: Ports['readSpend'] = async (id) => value(await readV7File(join(spends, z.uuid().parse(id)), spendSchema));
  const reserveOnce: Ports['reserveOnce'] = async (spend) => {
    const checked = spendSchema.parse(spend);
    const result = await withV7Lock(spends, async (held) => {
      if (await readSpend(checked.approvalId) !== undefined) return ok(false);
      return ok((await publishV7Bytes(join(held, checked.approvalId), v7CanonicalBytes(checked))).ok);
    });
    return result.ok && result.value;
  };
  const storageDomain = randomUUID();
  function ports(peer: Peer, location = writerDirectory): Ports {
    return { reserveOnce, readSpend, readCurrent, async withCurrentAccess(head, dispatch) {
      const writer = value(createV7OAuthWriter({ directory: location, binding: writerSeat, principal: writerId, storageDomain,
        generation: material.wire, owner: owner.handle.spki, signing: signing.handle.spki, executor: executor.handle.spki,
        recovery: recovery.handle.spki, signingHandle: signing.handle.id, recipientHandle: executor.handle.id },
      native(tenantId, writerSeat, [signing, executor]), fence(), openCheckpoint()));
      let consumedHead: V7OAuthHeadRef | undefined;
      let accessCopy: Uint8Array | undefined;
      let refreshCopy: Uint8Array | undefined;
      const next = await writer.run(head, (writerPorts) => {
        const exchange: V7GoogleRefreshOptions['exchange'] = async (candidate, actual, canDispatch) => {
          expect(actual).toEqual({ ...identity, issuer: approved.issuer, tokenEndpoint: approved.tokenEndpoint });
          expect(state.callback).toBe('synthetic-approved');
          refreshCopy = await writerPorts.resolveRefresh(candidate);
          const sent = await writerPorts.dispatch(candidate, () => {
            if (!canDispatch() || !state.active) return false;
            const clear = candidate.head.revision === 1 ? refreshCanary : replacementCanary;
            expect(Buffer.from(refreshCopy ?? []).toString()).toBe(clear);
            state.refreshes += 1;
            return true;
          });
          if (!sent) return { kind: 'ambiguous' };
          return { kind: 'replacement', refresh: Buffer.from(replacementCanary), access: Buffer.from(accessCanary), validForMs: 10_000 };
        };
        const engine = createV7GoogleRefresh({ ...writerPorts, generation: material.wire, approved, ownerKey: owner.publicKey, writerKey: signing.publicKey,
          recipients: { executorKid: executor.handle.kid, recoveryKid: recovery.handle.kid }, exchange });
        if (!engine) throw new Error('Invalid synthetic Gmail refresh fixture');
        return { refresh: engine.refresh, consume: (current) => { consumedHead = current; return engine.consume(current); } };
      }, (access) => {
        accessCopy = access;
        state.afterRefresh();
        if (!consumedHead) throw new Error('No current writer head');
        dispatch(live(consumedHead), (request) => {
          const raw = peer.get(access, request, state.wrongPeer);
          state.afterGet();
          return raw;
        });
      });
      if (accessCopy) expect([...accessCopy].every((byte) => byte === 0)).toBe(true);
      if (refreshCopy) expect([...refreshCopy].every((byte) => byte === 0)).toBe(true);
      return next.ok;
    } };
  }
  const grantBody = { plane: pins.plane, generation, identity, destination, kind: 'gmail-metadata-read', messageId, labelId,
    issuedAt: start, expiresAt: start + 10_000 };
  const grant = (patch: Record<string, unknown> = {}, signer = owner) => {
    const body = { ...grantBody, approvalId: randomUUID(), ...patch };
    return v7CanonicalBytes({ body, signature: signature(signer, v7CanonicalBytes([v7Protocol, 'gmail-metadata-approval', body])) });
  };
  return { state, approved, owner, executor, recovery, identity, material, pins, grant, grantBody, ports, callback, readCurrent, readSpend,
    writerDirectory, retained, spends, openCheckpoint, family, make: (peer: Peer, location?: string) => value(createV7GmailMetadataRead(pins, material.wire, ports(peer, location))) };
}

const wireText = (wire: Uint8Array) => Buffer.from(wire).toString('utf8');

function checkEvidence(subject: { generation: string; destination: string }, observations: unknown) {
  const witnesses = Array.from({ length: 4 }, () => generateKeyPairSync('ed25519'));
  const anchor = { subject: { ...subject, runId: randomUUID(), commit: 'a'.repeat(40), scope },
    previous: { sequence: 12, observedAt: start, digest: digest() } };
  const steps = ['separate-approval', 'exact-read', 'refusals-and-restart', 'isolated-restore'];
  const signPacket = (step: string, wire: Uint8Array) => {
    const witness = witnesses[steps.indexOf(step)];
    if (!witness) throw new Error('Unrecognized step');
    return encode(sign(null, wire, witness.privateKey));
  };
  const produced = value(produceV7GmailRehearsal(anchor, observations, signPacket));
  const pins = { ...anchor, bundleDigest: produced.digest, now: start + 10, maxAgeMs: 20,
    witnesses: witnesses.map(({ publicKey }) => encode(publicKey.export({ type: 'spki', format: 'der' }))) };
  const packet = z.strictObject({ body: z.record(z.string(), z.unknown()), signature: z.string() });
  const [first, second, third, fourth] = z.tuple([packet, packet, packet, packet]).parse(JSON.parse(wireText(produced.wire)));
  const expected = { status: 'synthetic-only', next: { sequence: 16, observedAt: start + 4, digest: fingerprint(fourth) },
    limitations: { googleNetwork: 'not qualified', googleOAuth: 'not qualified', actualScopeClassification: 'not qualified', verification: 'not qualified',
      casaApplicability: 'not qualified', casaResult: 'not qualified', testUserExpiry: 'not qualified', reconsent: 'not qualified', ownerRelease: 'not qualified' } };
  const accepted = value(validateV7GmailRehearsal(produced.wire, pins));
  expect(accepted).toEqual(expected);
  capture(wireText(produced.wire));
  const denied = (wire: Uint8Array, patch: Record<string, unknown> = {}) => {
    expect(validateV7GmailRehearsal(wire, { ...pins, ...patch })).toMatchObject({ ok: false, error: { code: 'validation' } });
  };
  denied(produced.wire, { previous: accepted.next });
  denied(produced.wire, { bundleDigest: digest() });
  denied(produced.wire, { subject: { ...anchor.subject, runId: randomUUID() } });
  denied(produced.wire, { subject: { ...anchor.subject, scope: drive } });
  denied(produced.wire, { previous: { ...anchor.previous, digest: digest() } });
  denied(produced.wire, { previous: { ...anchor.previous, sequence: 1 } });
  denied(produced.wire, { previous: { ...anchor.previous, observedAt: start + 1 } });
  denied(produced.wire, { now: start + 3 });
  denied(produced.wire, { now: start + 100 });
  denied(produced.wire, { witnesses: Array(4).fill(pins.witnesses[0]) });
  denied(produced.wire, { witnesses: [...pins.witnesses].reverse() });
  denied(produced.wire, { witnesses: [encode(Buffer.alloc(44)), ...pins.witnesses.slice(1)] });
  const wrongKey = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' });
  denied(produced.wire, { witnesses: [encode(wrongKey), ...pins.witnesses.slice(1)] });
  denied(new Uint8Array(16_385));
  const invalidBundle = (candidate: unknown) => {
    const wire = v7CanonicalBytes(candidate);
    denied(wire, { bundleDigest: hash(wire) });
  };
  invalidBundle([second, first, third, fourth]);
  invalidBundle([first, second, third]);
  invalidBundle([first, first, third, fourth]);
  invalidBundle([{ ...first, body: { ...first.body, domain: 'ztab/v7/gmail-release-evidence/live' } }, second, third, fourth]);
  invalidBundle([{ ...first, body: { ...first.body, subject: { ...anchor.subject, scope: drive } } }, second, third, fourth]);
  invalidBundle([{ ...first, body: { ...first.body, limitations: { ...expected.limitations, ownerRelease: 'qualified' } } }, second, third, fourth]);
  invalidBundle([{ ...first, signature: second.signature }, second, third, fourth]);
  invalidBundle([first, { ...second, body: { ...second.body, observation: first.body.observation } }, third, fourth]);
  const nonCanonical = Buffer.from(` ${wireText(produced.wire)}`);
  denied(nonCanonical, { bundleDigest: hash(nonCanonical) });
  expect(produceV7GmailRehearsal(anchor, [], signPacket)).toMatchObject({ ok: false });
  const raw = z.array(z.strictObject({ observedAt: z.int(), observation: z.unknown() })).parse(observations);
  expect(produceV7GmailRehearsal(anchor, raw.map((step) => ({ ...step, observedAt: start + 1 })), signPacket)).toMatchObject({ ok: false });
  expect(produceV7GmailRehearsal(anchor, raw, () => '')).toMatchObject({ ok: false });
}

async function scratch(test: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), 'ztab-gmail-'));
  try {
    await test(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

it('rehearses the exact Gmail read against independent TLS peers, durable custody and signed release witnesses', async () => {
  await scratch((root) => withPeers(root, async (peer) => {
    const f = await custody(root, peer.pin);
    const reader = f.make(peer);
    const approvalId = randomUUID();
    const grant = f.grant({ approvalId });
    const result = await reader.run(grant);
    expect(result).toEqual(validated);
    const callbackLeaks = capture(f.callback);
    const resultLeaks = capture(result);
    const intendedRequests = (await peer.calls('intended')).length;
    const wrongPeerRequests = (await peer.calls('wrong')).length;
    expect(await peer.calls('intended')).toEqual([{ method: 'GET', target, bearer: true }]);
    expect(wrongPeerRequests).toBe(0);
    expect(f.state.refreshes).toBe(1);
    const successor = value(await f.openCheckpoint().readCurrent(f.family));
    expect(successor.body.head).toMatchObject({ generationId: f.material.genesis.generationId, revision: 2 });
    expect(successor.body.head.headDigest).not.toBe(f.material.genesis.headDigest);
    expect(await f.readSpend(approvalId)).toEqual({ approvalId, digest: fingerprint([v7Protocol, 'gmail-metadata-approval',
      { ...f.grantBody, approvalId }]) });
    const sealed = await readFile(join(f.writerDirectory, 'oauth-material.json'));
    const refreshLeaks = capture([wireText(sealed), wireText(await readFile(join(f.retained, 'oauth-checkpoint.json')))]);
    const expectRefused = async (result: Promise<unknown>, additional = 0) => {
      const denied = await result;
      expect(denied).toEqual(refused);
      capture(denied);
      expect((await peer.calls('intended')).length).toBe(additional);
      expect(await peer.calls('wrong')).toEqual([]);
    };
    const beforeRestart = (await peer.calls('intended')).length;
    await Promise.all([expectRefused(f.make(peer).run(grant), 1), expectRefused(reader.run(grant), 1)]);
    const replayRequests = (await peer.calls('intended')).length - beforeRestart;
    expect(f.state.refreshes).toBe(1);

    const driveOwner = keypair();
    const driveWriter = keypair();
    const foreign = await seal({ ...f.approved, scopes: [drive], familyId: randomUUID(), generationId: randomUUID(), poolId: randomUUID(),
      clientId: 'distinct-drive-desktop.apps.example.invalid', audience: digest(), ownerKid: driveOwner.handle.kid,
      writer: { executorId: randomUUID(), signingKid: driveWriter.handle.kid, epoch: 1 } }, driveOwner, keypair(), keypair());
    expect(createV7GmailMetadataRead(f.pins, foreign.wire, f.ports(peer))).toEqual(refused);
    await expectRefused(reader.run(f.grant({ generation: { ...f.pins.generation, generationId: foreign.genesis.generationId } })), 1);
    for (const identity of [{ ...f.identity, accountSubject: 'different-account' }, { ...f.identity, audience: digest() },
      { ...f.identity, scopes: [drive] }, { ...f.identity, scopes: [scope, drive] }, { ...f.identity, scopes: ['https://mail.google.com/'] }]) {
      await expectRefused(reader.run(f.grant({ identity })), 1);
    }
    await expectRefused(reader.run(f.grant({ destination: digest() })), 1);
    await expectRefused(reader.run(f.grant({ expiresAt: start })), 1);
    await expectRefused(reader.run(f.grant({ expiresAt: start + 30_001 })), 1);
    await expectRefused(reader.run(f.grant({ kind: 'gmail-preview' })), 1);
    await expectRefused(reader.run(f.grant({ preview: true })), 1);
    const ungrantedRequests = (await peer.calls('intended')).length - beforeRestart;
    await expectRefused(reader.run(f.grant({}, keypair())), 1);
    f.state.active = false;
    await expectRefused(reader.run(f.grant()), 1);
    f.state.active = true;
    f.state.now = start + 5;
    await expectRefused(reader.run(f.grant({ expiresAt: start + 5 })), 1);
    await expectRefused(reader.run(f.grant({ issuedAt: start + 6 })), 1);
    const staleOrForeignRequests = (await peer.calls('intended')).length - beforeRestart;
    expect(f.state.refreshes).toBe(1);

    f.state.wrongPeer = true;
    await expectRefused(reader.run(f.grant()), 1);
    expect(await peer.connections('wrong')).toBe(1);
    f.state.wrongPeer = false;
    const beforeRace = (await peer.calls('intended')).length;
    await peer.setMode('race');
    const race = await reader.run(f.grant());
    expect(race).toEqual(refused);
    const membershipRaceRequests = (await peer.calls('intended')).length - beforeRace;
    for (const [mode, count] of [['wrongId', 3], ['extra', 4], ['oversized', 5], ['invalidId', 6]] as const) {
      await peer.setMode(mode);
      await expectRefused(reader.run(f.grant()), count);
    }
    await peer.setMode('exact');
    f.state.afterRefresh = () => { f.state.active = false; };
    await expectRefused(reader.run(f.grant()), 6);
    f.state.active = true;
    f.state.afterRefresh = () => undefined;
    f.state.afterGet = () => { f.state.active = false; };
    await expectRefused(reader.run(f.grant()), 7);
    f.state.active = true;
    f.state.afterGet = () => undefined;

    const isolated = await directory(root, 'stopped-restore');
    const initialBytes = f.material.wire;
    await writeV7BytesExclusive(join(isolated, 'oauth-material.json'), initialBytes);
    const restored = f.make(peer, isolated);
    const beforeRestore = (await peer.calls('intended')).length;
    const refreshesBeforeRestore = f.state.refreshes;
    await expectRefused(restored.run(grant), beforeRestore);
    await expectRefused(restored.run(f.grant()), beforeRestore);
    expect(f.state.refreshes).toBe(refreshesBeforeRestore);
    const currentArchive = await readFile(join(f.writerDirectory, 'oauth-material.json'));
    const clean = await directory(root, 'stopped-current-restore');
    await writeV7BytesExclusive(join(clean, 'oauth-material.json'), currentArchive);
    const reopened = f.make(peer, clean);
    await expectRefused(reopened.run(grant), beforeRestore);
    const restoreCalls = (await peer.calls('intended')).length - beforeRestore;
    const afterRestore = await reopened.run(f.grant());
    expect(afterRestore).toEqual(validated);
    const restoredRequests = (await peer.calls('intended')).slice(beforeRestore);
    expect(restoredRequests).toEqual([{ method: 'GET', target, bearer: true }]);
    expect(await peer.calls('wrong')).toEqual([]);
    const restoreLeaks = capture([afterRestore, wireText(await readFile(join(isolated, 'oauth-material.json'))),
      wireText(await readFile(join(clean, 'oauth-material.json'))), wireText(await readFile(join(f.retained, 'oauth-checkpoint.json'))),
      ...(await Promise.all((await readdir(f.spends)).map((file) => readFile(join(f.spends, file), 'utf8'))))]);

    checkEvidence({ generation: f.material.genesis.generationDigest, destination: peer.pin }, [
      { observedAt: start + 1, observation: { step: 'separate-approval', ownerSigned: true, independentAccountPin: true, separateDesktopCustodyAndCheckpoint: true } },
      { observedAt: start + 2, observation: { step: 'exact-read', intendedRequests, wrongPeerRequests, fields: 'id,labelIds', format: 'metadata', statusOnly: result.ok } },
      { observedAt: start + 3, observation: { step: 'refusals-and-restart', replayRequests, ungrantedRequests, staleOrForeignRequests,
        wrongPeerConnections: await peer.connections('wrong'), wrongPeerRequests: (await peer.calls('wrong')).length,
        membershipRaceRequests, membershipRaceReleased: race.ok } },
      { observedAt: start + 4, observation: { step: 'isolated-restore', isolatedCheckpoint: true, replayOrStaleArchiveRequests: restoreCalls,
        freshApprovalRequests: restoredRequests.length, callbackLeaks, refreshLeaks, resultLeaks, restoreLeaks } },
    ]);
  }));
}, 30_000);

it('fails closed at reservation, scoped dispatch, and release boundaries', async () => {
  await scratch(async (root) => {
    const f = await custody(root, digest());
    const current = await f.readCurrent();
    const live = z.strictObject({ state: z.string(), head: z.strictObject({ tenantId: z.uuid(), familyId: z.uuid(), generationId: z.uuid(),
      generationDigest: v7DigestSchema, writerEpoch: z.int(), revision: z.int(), headDigest: v7DigestSchema }),
      now: z.int(), identity: z.unknown(), destination: v7DigestSchema }).parse(current);
    const reads: unknown[] = [];
    let saved: unknown;
    let getCount = 0;
    const readCurrent = () => Promise.resolve(reads.shift() ?? current);
    const reserveOnce: Ports['reserveOnce'] = (receipt) => { saved = receipt; return Promise.resolve(true); };
    const readSpend = () => Promise.resolve(saved);
    const get = () => { getCount += 1; return v7CanonicalBytes({ id: messageId, labelIds: [labelId] }); };
    const withCurrentAccess: Ports['withCurrentAccess'] = (_, dispatch) => { dispatch(current, get); return Promise.resolve(true); };
    const ports = { readCurrent, reserveOnce, readSpend, withCurrentAccess };
    const run = async (patch: Partial<Ports>, wire: unknown = f.grant()) => value(createV7GmailMetadataRead(f.pins, f.material.wire, { ...ports, ...patch })).run(wire);
    const deny = async (patch: Partial<Ports> = {}, wire: unknown = f.grant()) => { expect(await run(patch, wire)).toEqual(refused); };
    const tampered = { ...f.material.record, signature: encode(Buffer.alloc(64)) };
    for (const [pin, material] of [[{ ...f.pins, plane: 'live' }, f.material.wire], [f.pins, new Uint8Array()],
      [f.pins, v7CanonicalBytes(tampered)], [{ ...f.pins, owner: keypair().handle.spki }, f.material.wire],
      [{ ...f.pins, owner: encode(Buffer.alloc(91)) }, f.material.wire], [{ ...f.pins, identity: { ...f.identity, accountSubject: 'wrong' } }, f.material.wire]] as const) {
      expect(createV7GmailMetadataRead(pin, material, ports)).toEqual(refused);
    }
    expect(createV7GmailMetadataRead(f.pins, v7CanonicalBytes(value(await f.openCheckpoint().readCurrent(f.family))), ports)).toEqual(refused);
    await deny({}, 'not-wire');
    await deny({}, new Uint8Array());
    await deny({}, f.grant({ messageId: '../outside' }));
    await deny({}, f.grant({ issuedAt: start + 1, expiresAt: start }));
    await deny({ reserveOnce: () => Promise.resolve(false) });
    await deny({ readSpend: () => Promise.resolve(undefined) });
    await deny({ readSpend: () => Promise.resolve({ approvalId: randomUUID(), digest: digest() }) });
    reads.push(current, { ...live, head: { ...live.head, revision: 2, headDigest: digest() } });
    await deny();
    await deny({ readCurrent: () => Promise.resolve({ ...live, destination: digest() }) });
    await deny({ readCurrent: () => Promise.resolve({ ...live, identity: { ...f.identity, audience: digest() } }) });
    for (const patch of [{ tenantId: randomUUID() }, { familyId: randomUUID() }, { generationId: randomUUID() },
      { revision: 2, generationDigest: digest() }, { writerEpoch: live.head.writerEpoch + 1 }, { headDigest: digest() }]) {
      await deny({ readCurrent: () => Promise.resolve({ ...live, head: { ...live.head, ...patch } }) });
    }
    await deny({ withCurrentAccess: (_, dispatch) => { dispatch({ ...live, head: { ...live.head, revision: 3 } }, get); return Promise.resolve(true); } });
    await deny({ withCurrentAccess: () => Promise.resolve(true) });
    await deny({ withCurrentAccess: () => Promise.resolve(false) });
    expect(getCount).toBe(0);
    await deny({ withCurrentAccess: (_, dispatch) => { dispatch(current, get); dispatch(current, get); return Promise.resolve(true); } });
    expect(getCount).toBe(1);
    await deny({ withCurrentAccess: (_, dispatch) => { dispatch(current, () => Promise.resolve(null)); return Promise.resolve(true); } });
    let delayed: (() => void) | undefined;
    await deny({ withCurrentAccess: (_, dispatch) => { delayed = () => { dispatch(current, get); }; return Promise.resolve(true); } });
    delayed?.();
    expect(getCount).toBe(1);
    reads.push(current, current, { ...live, head: { ...live.head, revision: 2, headDigest: digest() } });
    await deny();
    await deny({ withCurrentAccess: (_, dispatch) => {
      dispatch({ ...live, now: start + 1 }, get);
      return Promise.resolve(true);
    } });
    expect(await run({})).toEqual(validated);
  });
});
