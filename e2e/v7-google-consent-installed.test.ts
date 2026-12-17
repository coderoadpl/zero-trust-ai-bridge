import { createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { openV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { createV7InstalledConsentStore } from '../adapters/crypto/v7-installed-consent-store.ts';
import { prepareV7InstalledOwnerOAuth, type V7MacosProvider } from '../adapters/crypto/v7-installed-role.ts';
import { replaceV7Bytes, withV7Lock } from '../adapters/crypto/v7-local-store.ts';
import { runV7InstalledGoogleConsent } from '../apps/owner/src/oauth-v7/installed-consent.ts';
import {
  parseV7OAuthRecord, v7OAuthDigestBytes, v7OAuthMaterialAad, v7OAuthRecipientInfo, v7OAuthSigningBytes, type V7OAuthGenerationAuthority,
} from '../core/contract/v7-oauth.ts';
import { v7HpkeSuite } from '../core/contract/v7-record.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '../core/contract/v7-wire.ts';
import { ok, type Result } from '../core/domain/result.ts';

const now = 1_800_000_000_000;
const interval = { issuedAt: now - 1_000, expiresAt: now + 90_000 };
const [ownerRole, agentRole, executorRole] = ['owner-signer-reviewer', 'requester', 'outbound-executor'] as const;
const roleNames = [ownerRole, agentRole, executorRole];
type Role = typeof roleNames[number];
const roles = {
  [ownerRole]: ['owner-signing', 'owner-review'], [agentRole]: ['agent-signing', 'agent-reply'],
  [executorRole]: ['executor-signing', 'executor-recipient'],
} as const;
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const digest = () => hash(randomBytes(32));
const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const decode = (str: string) => Buffer.from(str, 'base64url');
const preimage = (kind: string, tenant: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, tenant, body]);
const pinPreimage = (kind: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, body]);
const fixedSign = { dsaEncoding: 'ieee-p1363' } as const;
const localName = 'oauth-issuance.json';
const pinName = 'independent-pin.json';
const refreshText = 'controlled-provider-refresh-sentinel';
const callbackText = 'controlled-provider-code-sentinel';
const scope = 'https://www.googleapis.com/auth/drive.file';
const identitySchema = z.strictObject({ issuer: z.string(), clientId: z.string(), accountSubject: z.string(), scopes: z.array(z.string()) });
const currentState = z.strictObject({ kind: z.literal('current'), record: z.string(), attemptId: z.string() });
const localState = z.strictObject({ coordinate: z.unknown(), issuance: currentState, generation: z.unknown() });
const json = (input: Uint8Array): unknown => JSON.parse(Buffer.from(input).toString('utf8'));

type Boundaries = Parameters<typeof createV7InstalledConsentStore>[3];
type PinBoundary = Boundaries['pin'];
type PinCas = Parameters<PinBoundary['compareAndSwap']>[0];
type PinState = PinCas['expected'];
type Fixture = Awaited<ReturnType<typeof setup>>;

function value<T>(result: Result<T, unknown>) {
  if (!result.ok) throw new Error('Expected success');
  return result.value;
}

function makeKey() {
  const { privateKey: key, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const pin = { spki: encode(der), kid: hash(der) };
  return { key, publicKey, pin, handle: { ...pin, id: `${randomUUID()}.${pin.kid}` } };
}
type Key = ReturnType<typeof makeKey>;
const signBytes = (key: Key, payload: Uint8Array) => sign('sha256', payload, { key: key.key, ...fixedSign });
const verifies = (key: Key, payload: Uint8Array, proof: string) => verify('sha256', payload, { key: key.publicKey, ...fixedSign }, decode(proof));
const signed = <T>(key: Key, kind: string, tenant: string, body: T) => ({ body, signature: encode(signBytes(key, preimage(kind, tenant, body))) });
const signedPin = <K extends string, T>(key: Key, kind: K, body: T) => ({ format: 7 as const, kind, body, signature: encode(signBytes(key, pinPreimage(kind, body))) });

function installedFixture() {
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
  function install(role: Role) {
    const local = members[role];
    const { principal, binding, artifact, floors } = local.seat;
    const manifestDoc = signed(root, 'installed-manifest', tenant, manifest);
    const manifestDigest = hash(preimage('installed-manifest', tenant, manifest));
    const checkpoint = { tenant, epoch, ...interval, manifest: manifestDigest, clockFloor: now - 100 };
    const trust = { tenant, epoch, manifest: manifestDigest, root: root.pin, role, installationId: binding.installationId,
      checkpoint: hash(preimage('installed-checkpoint', tenant, checkpoint)), clockFloor: now - 100 };
    const certificate = signed(local.issuer, 'installed-certificate', tenant, { ...local.seat, tenant, epoch });
    const release = signed(publisher, 'installed-release', tenant, { role, tenant, principal, binding, artifact, floors });
    const admitted = { manifest: manifestDoc, certificate, release };
    const observed = { role, binding, artifact };
    const enrolledCurrent = signed(root, 'installed-checkpoint', tenant, checkpoint);
    const opened: Uint8Array[] = [];
    const signedInputs: Uint8Array[] = [];
    const nativeCalls: string[] = [];
    const reviews: Uint8Array[] = [];
    const controls = {
      now, observed: (): unknown => observed, current: (): unknown => enrolledCurrent, admission: (): unknown => admitted,
      review: () => true,
    };
    const provider: V7MacosProvider = {
      snapshot: () => ({ trust: v7CanonicalBytes(trust), admission: v7CanonicalBytes(controls.admission()),
        current: v7CanonicalBytes(controls.current()), observed: controls.observed(), now: controls.now }),
      readProtectedInput: () => { throw new Error('Static input is not part of OAuth'); },
      confirmReview(review, deadline) {
        expect(deadline).toBeGreaterThan(controls.now);
        reviews.push(Uint8Array.from(review));
        return controls.review();
      },
      async perform(operation) {
        nativeCalls.push(operation.operation);
        expect(operation.binding).toEqual(binding);
        expect(operation.scope.tenantId).toBe(tenant);
        expect(operation.scope.floor).toBe('hardware-required');
        if (operation.operation === 'create') throw new Error('OAuth may not enroll keys');
        const [signingPurpose, recipientPurpose] = roles[role];
        const key = operation.scope.purpose === signingPurpose ? local.signing : local.recipient;
        expect([signingPurpose, recipientPurpose]).toContain(operation.scope.purpose);
        expect(operation.id).toBe(key.handle.id);
        if (operation.operation === 'describe') return { ok: true, value: { ...key.handle, binding, scope: operation.scope, provenance: 'secure-enclave' } };
        if (operation.operation === 'sign') {
          signedInputs.push(Uint8Array.from(operation.bytes));
          return { ok: true, value: signBytes(key, operation.bytes) };
        }
        const { info, aad, enc, wrappedKey } = operation.input;
        const proof = await openV7DataKey(key, info, aad, { enc: encode(enc), wrappedKey: encode(wrappedKey) });
        if (!proof) throw new Error('Invalid substitute native proof');
        opened.push(proof);
        return { ok: true, value: proof };
      },
    };
    return { provider, controls, observed, admitted, enrolledCurrent, opened, signedInputs, reviews, nativeCalls };
  }
  return { tenant, epoch, resource, members, recovery, install };
}

async function setup(root: string) {
  const native = installedFixture();
  const owner = native.members[ownerRole];
  const executor = native.members[executorRole];
  const seat = native.install(ownerRole);
  const independent = makeKey();
  const kit = makeKey();
  const archive = makeKey();
  const identity = { issuer: 'https://accounts.google.com', clientId: 'controlled-desktop-client', accountSubject: 'controlled-account', scopes: [scope] } as const;
  const approved: V7OAuthGenerationAuthority = { ...identity, scopes: [...identity.scopes], tenantId: native.tenant, poolId: native.resource.poolId,
    familyId: randomUUID(), generationId: randomUUID(), provider: 'google', tokenEndpoint: 'https://oauth2.googleapis.com/token',
    audience: digest(), ownerKid: owner.signing.pin.kid, writer: { executorId: executor.seat.principal, signingKid: executor.signing.pin.kid, epoch: native.epoch } };
  const desktop = { kind: 'desktop', clientId: approved.clientId, tokenEndpoint: approved.tokenEndpoint };
  const pins = { authority: approved, ownerPrincipal: owner.seat.principal, ownerInstallation: owner.seat.binding.installationId,
    owner: owner.signing.pin, executor: executor.recipient.pin, recovery: native.recovery.pin, independent: independent.pin, kit: kit.pin, archive: archive.pin };
  const coordinate = { tenantId: approved.tenantId, familyId: approved.familyId, configuration: hash(v7CanonicalBytes(pins)) };
  const local = join(root, 'owner');
  const isolated = join(root, 'isolated');
  const custody = join(root, 'independent-custody');
  for (const dir of [local, isolated, custody]) await mkdir(dir, { mode: 0o700 });
  const file = join(local, localName);
  const custodyFile = join(custody, pinName);
  const pinBody = z.strictObject({ coordinate: z.strictObject({ tenantId: z.string(), familyId: z.string(), configuration: z.string() }),
    state: z.discriminatedUnion('kind', [z.strictObject({ kind: z.literal('empty') }), currentState,
      z.strictObject({ kind: z.literal('pending'), attemptId: z.string(), deadline: z.number() })]) });
  const durable = z.strictObject({ format: z.literal(7), kind: z.literal('fixture-retained-pin'), body: pinBody, signature: z.string() });
  const savePin = (state: PinState) => v7CanonicalBytes(signedPin(independent, 'fixture-retained-pin', { coordinate, state }));
  const loadPin = async () => {
    const saved = value(parseV7Wire(durable, await readFile(custodyFile)));
    expect(verifies(independent, pinPreimage(saved.kind, saved.body), saved.signature)).toBe(true);
    return saved.body;
  };
  await withV7Lock(custody, (held) => replaceV7Bytes(held, pinName, savePin({ kind: 'empty' }), () => Promise.resolve(ok(true))));
  const events: string[] = [];
  type Attestation = ReturnType<typeof signedPin<'oauth-issuance-pin', { coordinate: typeof coordinate; challenge: string; state: PinState }>>;
  const hooks: {
    attestation: (proof: Attestation) => Attestation;
    beforePinCommit: (input: PinCas) => void | Promise<void>;
    afterPinCommit: (input: PinCas) => void | Promise<void>;
    isolation: () => unknown;
  } = {
    attestation: (proof) => proof,
    beforePinCommit: () => undefined,
    afterPinCommit: () => undefined,
    isolation: () => ({ isolated: true, ingressOff: true, workersOff: true }),
  };
  const boundary: Boundaries = {
    pin: {
      async readCurrent(family, challenge) {
        expect(family.tenantId).toBe(coordinate.tenantId);
        expect(family.familyId).toBe(coordinate.familyId);
        const durable = await loadPin();
        events.push(`read:${durable.state.kind}`);
        return v7CanonicalBytes(hooks.attestation(signedPin(independent, 'oauth-issuance-pin', { ...durable, challenge })));
      },
      async compareAndSwap(input) {
        expect(input.coordinate).toEqual(coordinate);
        const result = await withV7Lock(custody, async (held) => {
          await hooks.beforePinCommit(input);
          const save = await replaceV7Bytes(held, pinName, savePin(input.next), async () => {
            expect((await loadPin()).state).toEqual(input.expected);
            return ok(true);
          }, () => {
            input.requireLiveAtCommit();
            return ok(true);
          });
          events.push(`write:${input.next.kind}`);
          await hooks.afterPinCommit(input);
          return save;
        });
        return result.ok;
      },
    },
    confirmIsolatedRestore: () => hooks.isolation(),
  };
  const store = (path = local, changes: Partial<typeof pins> = {}, provider = seat.provider) =>
    value(createV7InstalledConsentStore(path, { ...pins, ...changes }, provider, boundary));
  return { native, seat, owner, executor, independent, kit, archive, identity, approved, desktop, pins, coordinate, local, isolated, custody, file,
    custodyFile, events, hooks, boundary, loadPin, savePin, store };
}

async function withFixture(run: (fixture: Fixture) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'v7-installed-consent-'));
  try {
    await run(await setup(directory));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

type ProviderPorts = Parameters<typeof runV7InstalledGoogleConsent>[2];
type Exchange = Parameters<ProviderPorts['exchange']>[0];
function controlledProvider(f: Fixture) {
  const material = Buffer.from(refreshText);
  let receive: (callback: unknown) => void;
  let challenge = '';
  const port = 48_221;
  const exchanges: Exchange[] = [];
  const canaries = [refreshText, callbackText];
  const controls: { reply: ProviderPorts['exchange'] } = {
    reply: () => Promise.resolve({ identity: identitySchema.parse(f.identity), refresh: material }),
  };
  const ports: ProviderPorts = {
    listen: (callback) => {
      receive = callback;
      return Promise.resolve({ port, close: () => { f.events.push('closed'); return Promise.resolve(); } });
    },
    openBrowser: (url) => {
      const params = new URL(url).searchParams;
      expect(params.get('client_id')).toBe(f.approved.clientId);
      expect(params.get('scope')).toBe(scope);
      expect(params.get('code_challenge_method')).toBe('S256');
      challenge = params.get('code_challenge') ?? '';
      const request = { method: 'GET', host: `127.0.0.1:${port}`, peer: '127.0.0.1', target: `/oauth/callback?state=${params.get('state')}&code=${callbackText}` };
      receive(request);
      receive(request);
      return Promise.resolve();
    },
    exchange: async (attempt) => {
      exchanges.push(attempt);
      expect(attempt.redirectUri).toBe(`http://127.0.0.1:${port}/oauth/callback`);
      expect(attempt.clientId).toBe(f.approved.clientId);
      expect(Buffer.from(attempt.code).toString()).toBe(callbackText);
      expect(hash(attempt.verifier)).toBe(challenge);
      canaries.push(Buffer.from(attempt.verifier).toString('ascii'));
      expect(await readdir(f.local)).toContain(localName);
      expect((await f.loadPin()).state.kind).toBe('pending');
      f.events.push('exchange');
      return controls.reply(attempt);
    },
  };
  return { material, exchanges, controls, ports, canaries };
}

const wipeCheck = (input: Uint8Array) => { expect(input.every((byte) => byte === 0)).toBe(true); };
const start = (f: Fixture, provider = controlledProvider(f), store = f.store(), timeout?: number) =>
  runV7InstalledGoogleConsent(f.desktop, f.approved, provider.ports, store, timeout);
const wire = async (f: Fixture) => localState.parse(json(await readFile(f.file)));
async function offline(f: Fixture) {
  const saved = await wire(f);
  const kitWire = v7CanonicalBytes(signedPin(f.kit, 'oauth-issuance-kit', { coordinate: f.coordinate, kitId: randomUUID() }));
  const archiveBody = { kit: hash(kitWire), issuance: saved.issuance, generation: saved.generation };
  const archiveWire = v7CanonicalBytes(signedPin(f.archive, 'oauth-issuance-archive', archiveBody));
  return { kitWire, archiveWire, archiveBody };
}

const suspended = { ok: false, error: 'suspended' };
const invalid = { ok: false, error: 'invalid' };
const deferred = <T>() => {
  let finish: (value: T) => void;
  const promise = new Promise<T>((resolve) => { finish = resolve; });
  return { promise, resolve: (value: T) => { finish(value); } };
};

describe('installed-role OAuth composition with injected native boundary; actual macOS host/package binding is a separate exact artifact witness', () => {
  it('reserves before exchange, seals only for the pinned recipients, and restores exactly the independently current generation', async () => withFixture(async (f) => {
    const controlled = controlledProvider(f);
    const result = value(await start(f, controlled));
    expect(f.events).toEqual(['closed', 'read:empty', 'write:pending', 'read:pending', 'exchange', 'read:pending', 'write:current', 'read:current']);
    expect(controlled.exchanges).toHaveLength(1);
    const [exchanged] = controlled.exchanges;
    if (!exchanged) throw new Error('Missing exchange');
    for (const buffer of [controlled.material, exchanged.code, exchanged.verifier, ...f.seat.opened]) wipeCheck(buffer);
    const saved = await wire(f);
    const generation = value(parseV7OAuthRecord(v7CanonicalBytes(saved.generation)));
    if (generation.kind !== 'oauth-generation') throw new Error('Missing generation');
    const preimage = v7OAuthSigningBytes(generation);
    const headDigest = hash(v7OAuthDigestBytes(generation));
    expect(result).toEqual({ tenantId: f.approved.tenantId, familyId: f.approved.familyId, generationId: f.approved.generationId,
      generationDigest: headDigest, headDigest, writerEpoch: f.approved.writer.epoch, revision: 1 });
    expect(f.seat.reviews).toEqual([preimage]);
    expect(f.seat.signedInputs.at(-1)).toEqual(preimage);
    expect(verifies(f.owner.signing, preimage, generation.signature)).toBe(true);
    const aad = v7OAuthMaterialAad(generation);
    const { nonce, sealedValue, recipients } = generation.body.material;
    const wrong = makeKey();
    for (const [recipient, intended] of [[recipients[0], f.executor.recipient], [recipients[1], f.native.recovery]] as const) {
      expect(recipient.kid).toBe(intended.pin.kid);
      const info = v7OAuthRecipientInfo(generation, recipient.kid);
      expect(await openV7DataKey(wrong, info, aad, recipient)).toBeUndefined();
      const key = await openV7DataKey(intended, info, aad, recipient);
      if (!key) throw new Error('Expected exact recipient');
      const ciphertext = decode(sealedValue);
      const decipher = createDecipheriv('aes-256-gcm', key, decode(nonce)).setAAD(aad).setAuthTag(ciphertext.subarray(-16));
      const clear = Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
      try { expect(clear.toString()).toBe(refreshText); }
      finally { clear.fill(0); key.fill(0); }
    }
    const { kitWire, archiveWire } = await offline(f);
    const restored = await f.store(f.isolated).restore(kitWire, archiveWire);
    expect(restored).toEqual({ ok: true, value: result });
    expect(await readFile(join(f.isolated, localName))).toEqual(await readFile(f.file));
    for (const dir of [f.local, f.custody, f.isolated]) {
      for (const entry of await readdir(dir)) {
        const raw = await readFile(join(dir, entry), 'utf8');
        for (const secret of controlled.canaries) {
          expect(raw).not.toContain(secret);
          expect(raw).not.toContain(encode(Buffer.from(secret)));
        }
      }
    }
    expect(await start(f)).toEqual(suspended);
  }));

  it.each(['lost-reply', 'identity', 'review', 'key-binding-after-exchange', 'local-changed-before-issue'])('does not re-exchange after %s', async (failure) => withFixture(async (f) => {
    const controlled = controlledProvider(f);
    controlled.controls.reply = async () => {
      expect(f.seat.nativeCalls).toContain('open');
      switch (failure) {
        case 'lost-reply': controlled.material.fill(0); return undefined;
        case 'identity': return { identity: { ...f.identity, accountSubject: 'foreign-account' }, refresh: controlled.material };
        case 'review': f.seat.controls.review = () => false; break;
        case 'key-binding-after-exchange': f.seat.controls.observed = () => ({ ...f.seat.observed, artifact: { ...f.seat.observed.artifact, module: digest() } }); break;
        case 'local-changed-before-issue': await writeFile(f.file, 'invalid-state'); break;
      }
      return { identity: identitySchema.parse(f.identity), refresh: controlled.material };
    };
    expect(await start(f, controlled)).toEqual(failure === 'identity' ? invalid : suspended);
    expect(controlled.exchanges).toHaveLength(1);
    wipeCheck(controlled.material);
    expect((await f.loadPin()).state.kind).toBe('pending');
    const again = controlledProvider(f);
    expect(await start(f, again)).toEqual(suspended);
    expect(again.exchanges).toHaveLength(0);
  }));

  it.each(['pin-refuses', 'lost-commit-ack', 'lost-pin-read', 'corrupted-generation', 'different-digest', 'stale-pin', 'bad-signed-pin', 'replayed-attestation'])(
    'returns no head when durability or independent read-back fails: %s', async (failure) => withFixture(async (f) => {
      f.hooks.beforePinCommit = ({ next }) => {
        if (next.kind === 'current' && failure === 'pin-refuses') throw new Error('Independent CAS unavailable');
      };
      const previousAttestation = f.hooks.attestation;
      f.hooks.afterPinCommit = async ({ next }) => {
        if (next.kind !== 'current') return;
        if (failure === 'lost-commit-ack') throw new Error('Power loss after pin commit');
        if (failure === 'corrupted-generation') {
          const saved = await wire(f);
          const generation = value(parseV7OAuthRecord(v7CanonicalBytes(saved.generation)));
          await writeFile(f.file, v7CanonicalBytes({ ...saved, generation: { ...generation, signature: encode(randomBytes(64)) } }));
        }
        if (failure === 'different-digest') {
          const saved = await wire(f);
          const generation = value(parseV7OAuthRecord(v7CanonicalBytes(saved.generation)));
          if (generation.kind !== 'oauth-generation') throw new Error('Expected generation');
          const body = { ...generation.body, material: { ...generation.body.material, nonce: encode(randomBytes(12)) } };
          const signature = encode(signBytes(f.owner.signing, v7OAuthSigningBytes({ ...generation, body })));
          await writeFile(f.file, v7CanonicalBytes({ ...saved, generation: { ...generation, body, signature } }));
        }
        f.hooks.attestation = (proof) => {
          if (failure === 'lost-pin-read') throw new Error('No current pin read-back');
          if (failure === 'stale-pin') return signedPin(f.independent, proof.kind, { ...proof.body, state: { kind: 'empty' } });
          if (failure === 'bad-signed-pin') return signedPin(makeKey(), proof.kind, proof.body);
          if (failure === 'replayed-attestation') return signedPin(f.independent, proof.kind, { ...proof.body, challenge: digest() });
          return previousAttestation(proof);
        };
      };
      const controlled = controlledProvider(f);
      expect(await start(f, controlled)).toEqual(suspended);
      wipeCheck(controlled.material);
      expect((await wire(f)).issuance.kind).toBe('current');
      expect((await f.loadPin()).state.kind).toBe(failure === 'pin-refuses' ? 'pending' : 'current');
      const restarted = controlledProvider(f);
      expect(await start(f, restarted)).toEqual(suspended);
      expect(restarted.exchanges).toHaveLength(0);
    }),
  );

  it.each(['foreign-account', 'foreign-generation', 'foreign-writer', 'foreign-client', 'scope', 'artifact', 'manifest-signature', 'checkpoint',
    'requester', 'mode', 'symlink', 'wrong-configuration', 'unsigned-empty', 'not-an-ack', 'disappearing-local-reservation', 'authority-lost-after-reservation'])(
    'refuses before protected exchange: %s', async (failure) => withFixture(async (f) => {
      let changed = f.approved;
      let provider = f.seat.provider;
      switch (failure) {
        case 'foreign-account': changed = { ...changed, accountSubject: 'foreign-account' }; break;
        case 'foreign-generation': changed = { ...changed, generationId: randomUUID() }; break;
        case 'foreign-writer': changed = { ...changed, writer: { ...changed.writer, executorId: randomUUID() } }; break;
        case 'foreign-client': changed = { ...changed, clientId: 'foreign-client' }; break;
        case 'scope': changed = { ...changed, scopes: ['https://www.googleapis.com/auth/drive'] }; break;
        case 'artifact': f.seat.controls.observed = () => ({ ...f.seat.observed, artifact: { ...f.seat.observed.artifact, module: digest() } }); break;
        case 'manifest-signature': f.seat.controls.admission = () => ({ ...f.seat.admitted,
          manifest: { ...f.seat.admitted.manifest, signature: encode(randomBytes(64)) } }); break;
        case 'checkpoint': f.seat.controls.current = () => ({ ...f.seat.enrolledCurrent, signature: encode(randomBytes(64)) }); break;
        case 'requester': provider = f.native.install(agentRole).provider; break;
        case 'mode': await writeFile(f.file, '{}'); await chmod(f.file, 0o644); break;
        case 'symlink': await symlink(f.custodyFile, f.file); break;
        case 'wrong-configuration': f.hooks.attestation = (proof) => signedPin(f.independent, proof.kind,
          { ...proof.body, coordinate: { ...f.coordinate, configuration: digest() } }); break;
        case 'unsigned-empty': f.hooks.attestation = (proof) => ({ ...proof, signature: encode(randomBytes(64)) }); break;
        case 'not-an-ack': f.boundary.pin.compareAndSwap = () => Promise.resolve(false); break;
        case 'disappearing-local-reservation': f.hooks.afterPinCommit = () => rm(f.file); break;
        case 'authority-lost-after-reservation': {
          const snapshot = provider.snapshot.bind(provider);
          let remaining = Infinity;
          f.hooks.attestation = (proof) => {
            if (proof.body.state.kind === 'pending') remaining = 2;
            return proof;
          };
          provider = { ...provider, snapshot: () => { if (--remaining === 0) f.seat.controls.now = now - 1; return snapshot(); } };
          break;
        }
      }
      const controlled = controlledProvider(f);
      const result = await runV7InstalledGoogleConsent({ ...f.desktop, clientId: changed.clientId }, changed, controlled.ports, f.store(f.local, {}, provider));
      expect(result).toEqual(failure === 'scope' ? invalid : suspended);
      expect(controlled.exchanges).toHaveLength(0);
      expect(f.seat.reviews).toHaveLength(0);
    }),
  );

  it('requires distinct valid public pins and strictly validates the configured authority', () => withFixture((f) => {
    for (const pins of [{ ...f.pins, extra: true }, { ...f.pins, independent: f.pins.owner },
      { ...f.pins, executor: { ...f.pins.executor, kid: digest() } }, { ...f.pins, authority: { ...f.approved, ownerKid: digest() } }]) {
      expect(createV7InstalledConsentStore(f.local, pins, f.seat.provider, f.boundary)).toEqual(invalid);
    }
    return Promise.resolve();
  }));

  it.each(['empty', 'oversize', 'foreign', 'pin-lost', 'state-diverged', 'deadline'])(
    'a direct reserved lease is one-use and wipes rejected inputs: %s', async (failure) => withFixture(async (f) => {
      const controller = new AbortController();
      const lease = value(await f.store().reserve(f.approved, { signal: controller.signal, deadline: performance.now() + 10_000 }));
      const refresh = failure === 'empty' ? Buffer.alloc(0) : failure === 'oversize' ? Buffer.alloc(16_385, 1) : Buffer.from(refreshText);
      const approved = failure === 'foreign' ? { ...f.approved, generationId: randomUUID() } : f.approved;
      if (failure === 'pin-lost') f.hooks.attestation = (proof) => signedPin(f.independent, proof.kind, { ...proof.body, state: { kind: 'empty' } });
      if (failure === 'state-diverged') await rm(f.file);
      if (failure === 'deadline') controller.abort();
      const expected = ['empty', 'oversize', 'foreign'].includes(failure) ? invalid : suspended;
      expect(await lease.issue(approved, refresh)).toEqual(expected);
      wipeCheck(refresh);
      const second = Buffer.from(refreshText);
      expect(await lease.issue(f.approved, second)).toEqual(suspended);
      wipeCheck(second);
      expect((await f.loadPin()).state.kind).toBe('pending');
      expect(f.seat.reviews).toHaveLength(0);
    }),
  );

  it('the installed owner generation operation refuses a foreign body and cannot be reused as a signer', async () => withFixture(async (f) => {
    value(await start(f));
    const generation = value(parseV7OAuthRecord(v7CanonicalBytes((await wire(f)).generation)));
    const owner = value(await prepareV7InstalledOwnerOAuth(f.seat.provider, { ...f.pins,
      executorKid: f.pins.executor.kid, recoveryKid: f.pins.recovery.kid }, () => undefined));
    expect(await owner.signGeneration({ ...generation.body, familyId: randomUUID() })).toEqual({ ok: false, error: 'stopped' });
    expect(await owner.signGeneration(generation.body)).toEqual({ ok: false, error: 'stopped' });
    expect(f.seat.reviews).toHaveLength(1);
  }));

  it.each(['late-material', 'late-absent-reply', 'late-durable-pin'])(
    'binds the monotonic deadline through %s', async (failure) => withFixture(async (f) => {
      const started = performance.now();
      let elapsed = 0;
      const clock = vi.spyOn(performance, 'now').mockImplementation(() => started + elapsed);
      try {
        const controlled = controlledProvider(f);
        if (failure === 'late-durable-pin') {
          f.hooks.beforePinCommit = ({ next }) => { if (next.kind === 'current') elapsed = 12_000; };
        } else {
          controlled.controls.reply = () => {
            elapsed = 12_000;
            return Promise.resolve(failure === 'late-material' ? { identity: f.identity, refresh: controlled.material } : undefined);
          };
        }
        expect(await start(f, controlled, f.store(), 10_000)).toEqual(suspended);
        expect(controlled.exchanges).toHaveLength(1);
        if (failure !== 'late-absent-reply') wipeCheck(controlled.material);
        expect((await f.loadPin()).state.kind).toBe('pending');
        expect(f.seat.reviews).toHaveLength(failure === 'late-durable-pin' ? 1 : 0);
      } finally {
        clock.mockRestore();
      }
    }),
  );

  it('discards the provider reply after the protocol aborts an in-flight exchange', async () => withFixture(async (f) => {
    const controlled = controlledProvider(f);
    const entered = deferred<Exchange>();
    const reply = deferred<Awaited<ReturnType<ProviderPorts['exchange']>>>();
    controlled.controls.reply = (attempt) => { entered.resolve(attempt); return reply.promise; };
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const outstanding = start(f, controlled, f.store(), 10_000);
      const attempt = await entered.promise;
      await vi.advanceTimersByTimeAsync(10_000);
      expect(await outstanding).toEqual(suspended);
      expect(attempt.signal.aborted).toBe(true);
      wipeCheck(attempt.code);
      wipeCheck(attempt.verifier);
      reply.resolve({ identity: f.identity, refresh: controlled.material });
      await vi.advanceTimersByTimeAsync(0);
      wipeCheck(controlled.material);
      expect((await f.loadPin()).state.kind).toBe('pending');
      expect(f.seat.reviews).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  }));

  it.each(['bad-kit', 'bad-archive', 'foreign-kit', 'different-kit', 'invalid-generation', 'stale-pin', 'not-isolated', 'late-isolation-loss'])(
    'does not activate an isolated restore with %s', async (failure) => withFixture(async (f) => {
      value(await start(f));
      let { kitWire, archiveWire, archiveBody } = await offline(f);
      const archiveDocument = (key = f.archive) => v7CanonicalBytes(signedPin(key, 'oauth-issuance-archive', archiveBody));
      switch (failure) {
        case 'bad-kit': kitWire = v7CanonicalBytes(signedPin(makeKey(), 'oauth-issuance-kit', { coordinate: f.coordinate, kitId: randomUUID() })); break;
        case 'bad-archive': archiveWire = archiveDocument(makeKey()); break;
        case 'foreign-kit': kitWire = v7CanonicalBytes(signedPin(f.kit, 'oauth-issuance-kit', { coordinate: { ...f.coordinate, familyId: randomUUID() }, kitId: randomUUID() })); break;
        case 'different-kit': kitWire = v7CanonicalBytes(signedPin(f.kit, 'oauth-issuance-kit', { coordinate: f.coordinate, kitId: randomUUID() })); break;
        case 'invalid-generation': archiveBody = { ...archiveBody, generation: {} }; archiveWire = archiveDocument(); break;
        case 'stale-pin': await writeFile(f.custodyFile, f.savePin({ ...archiveBody.issuance, record: digest() })); break;
        case 'not-isolated': f.hooks.isolation = () => ({ isolated: true, ingressOff: true, workersOff: false }); break;
        case 'late-isolation-loss': {
          const reports = f.hooks.isolation;
          f.hooks.attestation = (proof) => { f.hooks.isolation = () => ({ isolated: true, ingressOff: false, workersOff: true }); return proof; };
          expect(reports()).toEqual({ isolated: true, ingressOff: true, workersOff: true });
          break;
        }
      }
      expect(await f.store(f.isolated).restore(kitWire, archiveWire)).toEqual(suspended);
      expect(await readdir(f.isolated)).toEqual([]);
    }),
  );
});
