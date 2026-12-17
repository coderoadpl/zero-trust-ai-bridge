import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';
import type { z } from 'zod';

import type { v7FleetInstalledRole as schemas } from '#core/contract/v7-fleet-installed-role.ts';
import type { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7SignedDigest, v7Verify } from '../adapters/crypto/v7-credentials.ts';
import { startV7FleetInstalledRole } from '../adapters/crypto/v7-fleet-installed-role.ts';
import { openV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import type { LinuxTpmProvider } from '../adapters/crypto/v7-key-store/linux/backend.ts';
import type { SecureEnclaveProvider } from '../adapters/crypto/v7-key-store/macos/backend.ts';

type Pins = z.infer<typeof schemas.pins>;
type Seat = z.infer<typeof schemas.certificate>['body'];
type Current = z.infer<typeof schemas.current>['body'];
type History = z.infer<typeof v7FleetRosterHistorySchema>;
type Role = Pins['identity']['role'];
type Platform = Pins['artifact']['platform'];
type NativeOp = Parameters<SecureEnclaveProvider['perform']>[0]['operation'];
type Sources = Parameters<typeof startV7FleetInstalledRole>[2];

const now = 1_798_000_000_000;
const mac = 'macos-arm64';
const linux = 'linux-x64';
const requester = 'device-requester';
const executor = 'outbound-executor';
const digest = () => randomBytes(32).toString('base64url');
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const ids = () => ({ storage: digest(), update: digest(), control: digest() });
const refusal = err('refused');
const stop = err('stopped');

function value<T>(result: Result<T, unknown>) {
  expect(result.ok).toBe(true);
  if (!result.ok) throw new Error('Expected fixture admission');
  return result.value;
}

function makeKey() {
  const { privateKey: key, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return { key, publicKey, spki: der.toString('base64url'), kid: hash(der) };
}

type Key = ReturnType<typeof makeKey>;
const sig = ({ key }: Key, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signed = <K extends string, B>(key: Key, kind: K, tenant: string, body: B) => ({ format: 7 as const, kind, body,
  signature: sig(key, v7CanonicalBytes([v7Protocol, kind, tenant, body])).toString('base64url') });

function fixture(role: Role = requester, platform: Platform = mac) {
  const tenant = randomUUID();
  const issuer = makeKey();
  const publisher = makeKey();
  const owner = makeKey();
  const witness = makeKey();
  const signing = makeKey();
  const recipient = makeKey();
  const firstDeviceKey = role === requester ? signing : makeKey();
  const rawDevice = (key = makeKey(), aud = makeKey()) => ({ id: randomUUID(), credential: randomUUID(),
    signing: key.spki, audience: aud.spki, namespace: randomUUID(), assurance: 'hardware-required' as const });
  const signingKeys = [firstDeviceKey, makeKey()] as const;
  const device = rawDevice(firstDeviceKey, role === requester ? recipient : makeKey());
  const peer = rawDevice(signingKeys[1]);
  const rosterScope = { tenant, installation: randomUUID(), pool: randomUUID() };
  const rosterExecutor = { id: randomUUID(), signing: (role === executor ? signing : makeKey()).spki,
    recipient: (role === executor ? recipient : makeKey()).spki, writer: makeKey().spki, epoch: 7 };
  const issuance: History['issued']['body']['issuance'] = { scope: rosterScope, owner: owner.spki, executor: rosterExecutor,
    issuedAt: now - 60_000, expiresAt: now + 60_000, devices: [device, peer] };
  const grants = [digest(), digest()] satisfies [string, string];
  const makeIssued = (candidate = issuance) => {
    const anchor = v7Digest('fleet-roster-issuance', candidate);
    const prove = (index: 0 | 1) => signed(signingKeys[index], 'fleet-device-enrollment', tenant, { anchor, device: candidate.devices[index] }).signature;
    return signed(owner, 'fleet-roster', tenant, { version: 1 as const, revision: 1 as const, previous: null,
      issuance: candidate, possession: [prove(0), prove(1)] satisfies [string, string], grants });
  };
  const issued = makeIssued();
  const next = (carriedGrant: string, previous = v7SignedDigest(issued), key = owner) => signed(key, 'fleet-roster', tenant,
    { version: 1 as const, revision: 2 as const, previous, carriedGrant });
  const artifact = { platform, abi: 'ztab-v7-fleet-role-1' as const, digest: digest(), counter: 4 };
  const uuid = randomUUID();
  const binding: Pins['identity']['binding'] = platform === mac
    ? { platform, deviceId: uuid, accessGroup: 'example.ztab-fleet', uid: 1201 }
    : { platform, deviceId: digest(), uid: 1201 };
  const identity = { tenant, installation: role === requester ? device.namespace : rosterScope.installation,
    principal: role === requester ? device.id : rosterExecutor.id, role, binding, custody: ids() };
  const reserved = (uid: number) => ({ uid, principal: randomUUID(), installation: randomUUID(), custody: ids(), keyFingerprints: [digest()] });
  const pins: Pins = { identity, artifact, issuer: issuer.spki, publisher: publisher.spki, rosterOwner: owner.spki,
    rosterWitness: witness.spki, reserved: { a1: reserved(1202), attended: reserved(1203), recovery: reserved(1204), peer: reserved(1205) } };
  const keyPin = (key: Key) => ({ id: platform === mac ? `${randomUUID()}.${key.kid}` : key.kid, kid: key.kid, spki: key.spki });
  const seat: Seat = { identity, artifact, epoch: rosterExecutor.epoch, roster: v7SignedDigest(issued), issuer: issuer.kid,
    signing: { ...keyPin(signing), purpose: role === requester ? 'agent-signing' : 'executor-signing' },
    recipient: { ...keyPin(recipient), purpose: role === requester ? 'agent-reply' : 'executor-recipient' },
    floor: 'hardware-required', issuedAt: now - 60_000, expiresAt: now + 60_000 };
  const cert = (body: Seat = seat, key = issuer) => v7CanonicalBytes(signed(key, 'fleet-role-certificate', tenant, body));
  const release = (packagePin = artifact, key = publisher) => v7CanonicalBytes(signed(key, 'fleet-role-release', tenant,
    { tenant, installation: identity.installation, role, artifact: packagePin }));
  const enrollment = { certificate: cert(), release: release() };
  const controls = {
    host: structuredClone({ identity, now }),
    installer: { installation: identity.installation, state: 'accepted', approved: { ...artifact }, running: { ...artifact } },
    history: structuredClone<History>({ issued }),
    witnessKey: witness,
    current: (body: Current): Current => body,
    lost: new Set<string>(),
    describeAs: new Map<string, Partial<{ kid: string; spki: string; provenance: string }>>(),
    provenance: 'secure-enclave',
    binding: { installationId: identity.installation, deviceId: binding.deviceId, uid: binding.uid, accessGroup: 'example.ztab-fleet' },
    wrongChallenge: false,
    onNative: (operation: NativeOp) => { expect(operation).not.toBe('create'); },
  };
  const calls: NativeOp[] = [];
  const opens: Uint8Array[] = [];
  const signatures: Uint8Array[] = [];
  const nonces: string[] = [];
  const anchorSeat = structuredClone(seat);
  const macKeys: SecureEnclaveProvider = {
    async perform(request) {
      calls.push(request.operation);
      controls.onNative(request.operation);
      if (request.operation === 'create') return err('operation_refused');
      const handle = request.id === anchorSeat.signing.id ? anchorSeat.signing : anchorSeat.recipient;
      if (handle.id !== request.id || controls.lost.has(handle.id)) return err('lost_handle');
      const key = request.id === anchorSeat.signing.id ? signing : recipient;
      const scope = { tenantId: tenant, purpose: handle.purpose, floor: anchorSeat.floor };
      if (request.operation === 'describe') return ok({ id: request.id, kid: key.kid, spki: key.spki, binding: controls.binding,
        scope, provenance: controls.provenance, ...controls.describeAs.get(request.id) });
      if (request.operation === 'sign') {
        signatures.push(Uint8Array.from(request.bytes));
        return ok(sig(key, request.bytes));
      }
      const { enc, wrappedKey, aad, info } = request.input;
      const clear = controls.wrongChallenge ? new Uint8Array(32) : await openV7DataKey(key, info, aad,
        { enc: Buffer.from(enc).toString('base64url'), wrappedKey: Buffer.from(wrappedKey).toString('base64url') });
      if (!clear) return err('operation_refused');
      opens.push(clear);
      return ok(clear);
    },
  };
  const linuxKeys: LinuxTpmProvider = {
    create() { calls.push('create'); return Promise.resolve(err('operation_refused')); },
    sign() { calls.push('sign'); return Promise.resolve(err('operation_refused')); },
    describe(request) {
      calls.push('describe');
      if (controls.lost.has(request.id)) return Promise.resolve(err('lost_handle'));
      return Promise.resolve(ok({ ...request, effectiveUid: controls.binding.uid, tenantId: tenant,
        purpose: anchorSeat.signing.purpose, floor: anchorSeat.floor, spki: signing.spki, kid: signing.kid, provenance: 'tpm2-generated-fixed' }));
    },
  };
  const native: Sources['native'] = platform === mac ? { platform, keys: macKeys } : { platform, keys: linuxKeys };
  const sources: Sources = {
    native,
    readHost: () => controls.host,
    readInstaller: () => controls.installer,
    observeRoster(nonce) {
      nonces.push(nonce);
      const { history } = controls;
      const current = history.successor ?? history.issued;
      return Promise.resolve({ history: v7CanonicalBytes(history), current: v7CanonicalBytes(signed(controls.witnessKey, 'fleet-role-current', tenant,
        controls.current({ tenant, installation: identity.installation, nonce, head: v7SignedDigest(current),
          epoch: history.issued.body.issuance.executor.epoch + current.body.revision - 1,
          issuedAt: controls.host.now, expiresAt: controls.host.now + 1_000 }))) });
    },
  };
  const activateRoster = (history: History): Seat => {
    controls.history = history;
    const head = history.successor ?? history.issued;
    return { ...seat, roster: v7SignedDigest(head), epoch: history.issued.body.issuance.executor.epoch + head.body.revision - 1 };
  };
  const start = () => startV7FleetInstalledRole(pins, enrollment, sources);
  const operation = { role, device: device.id, commitment: digest() };
  return { start, sources, pins, seat, cert, release, enrollment, controls, calls, opens, signatures, nonces,
    signing, recipient, owner, issuer, publisher, issued, next, activateRoster, issuance, makeIssued, grants, device, peer, operation };
}

type Fixture = ReturnType<typeof fixture>;

function expectNoUse(f: Fixture) {
  expect(f.calls).not.toContain('create');
  expect(f.calls).not.toContain('open');
  expect(f.calls).not.toContain('sign');
}

describe('Z15B OS, native and installer fixtures; physical TPM/SE, systemd/launchd restart/reboot/lock/wake, ACLs and real installed signer/executor/recovery not qualified', () => {
  it.each<Role>([requester, executor])('admits %s only in its unattended lane, with a different recipient key', async (role) => {
    const f = fixture(role);
    const started = value(await f.start());
    expect(Object.keys(started)).toEqual(['attest']);
    const before = f.calls.length;
    expect(await started.attest({ ...f.operation, bearer: digest() })).toEqual(refusal);
    expect(await started.attest({ ...f.operation, handle: f.seat.signing.id })).toEqual(refusal);
    expect(await started.attest({ ...f.operation, role: 'owner-signer-reviewer' })).toEqual(refusal);
    expect(await started.attest({ ...f.operation, role: role === executor ? requester : executor })).toEqual(refusal);
    expect(f.calls).toHaveLength(before);
    const inProgress = started.attest(f.operation);
    expect(await started.attest(f.operation)).toEqual(refusal);
    const statement = value(await inProgress);
    expect(statement).toMatchObject({ kind: 'fleet-role-operation', body: { device: f.device.id, grant: f.grants[0],
      role, commitment: f.operation.commitment, epoch: f.seat.epoch, roster: f.seat.roster } });
    expect(v7Verify(statement, f.seat.identity.tenant, f.seat.signing.purpose, f.signing.spki)).toBe(true);
    expect(v7Verify(statement, f.seat.identity.tenant, f.seat.signing.purpose, f.recipient.spki)).toBe(false);
    expect(f.signatures.map((bytes): unknown => JSON.parse(Buffer.from(bytes).toString('utf8')))).toMatchObject([
      [v7Protocol, 'fleet-role-startup-possession', f.seat.identity.tenant, { device: null, commitment: null }],
      [v7Protocol, 'fleet-role-operation', f.seat.identity.tenant, { device: f.device.id, commitment: f.operation.commitment }],
    ]);
    expect(f.opens.map((bytes) => Buffer.from(bytes))).toEqual([Buffer.alloc(32), Buffer.alloc(32)]);
    expect(new Set(f.nonces).size).toBe(f.nonces.length);
    expect(f.nonces.length).toBeGreaterThan(f.calls.length);
    expect(f.calls).not.toContain('create');
    const fresh = value(await started.attest(role === executor ? { ...f.operation, device: f.peer.id } : f.operation));
    expect(fresh.body.nonce).not.toBe(statement.body.nonce);
    if (role === executor) expect(fresh.body.grant).toBe(f.grants[1]);
  });

  it.each<Role>([requester, executor])('stops Linux %s at the missing TPM recipient path without key use or replacement', async (role) => {
    const f = fixture(role, linux);
    expect(await f.start()).toEqual(err('recipient-unavailable'));
    expect(f.calls).toEqual(['describe']);
    expectNoUse(f);
    f.controls.lost.add(f.seat.signing.id);
    expect(await f.start()).toEqual(stop);
    expectNoUse(f);
  });

  it.each<[string, (f: Fixture) => void]>([
    ['wrong service UID', ({ controls }) => { controls.host.identity.binding.uid++; }],
    ['wrong OS principal', ({ controls }) => { controls.host.identity.principal = randomUUID(); }],
    ['copied installation on another device', ({ controls }) => { controls.host.identity.binding.deviceId = randomUUID(); }],
    ['foreign storage', ({ controls }) => { controls.host.identity.custody.storage = digest(); }],
    ['wrong installer installation', ({ controls }) => { controls.installer.installation = randomUUID(); }],
    ['in-flight installer checkpoint', ({ controls }) => { controls.installer.state = 'in-flight'; }],
    ['unapproved digest', ({ controls }) => { controls.installer.approved.digest = digest(); }],
    ['running downgrade', ({ controls }) => { controls.installer.running.counter--; }],
    ['wrong platform', ({ controls }) => { controls.installer.running.platform = linux; }],
    ['wrong ABI', ({ controls }) => { Object.assign(controls.installer.running, { abi: 'foreign-abi' }); }],
    ['future certificate', ({ controls }) => { controls.host.now = now - 60_001; }],
    ['expired certificate', ({ controls }) => { controls.host.now = now + 60_000; }],
  ])('stops before any native lookup for %s', async (_label, mutate) => {
    const f = fixture();
    mutate(f);
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
    expect(f.nonces).toEqual([]);
  });

  it.each<[string, (f: Fixture) => void]>([
    ['A1 service UID', ({ pins }) => { pins.reserved.a1.uid = pins.identity.binding.uid; }],
    ['attended principal', ({ pins }) => { pins.reserved.attended.principal = pins.identity.principal; }],
    ['recovery installation', ({ pins }) => { pins.reserved.recovery.installation = pins.identity.installation; }],
    ['peer update authority', ({ pins }) => { pins.reserved.peer.custody.update = pins.identity.custody.control; }],
    ['offline recovery key reused as recipient', ({ pins, seat }) => { pins.reserved.recovery.keyFingerprints = [seat.recipient.kid]; }],
    ['publisher also issuer', ({ pins }) => { pins.publisher = pins.issuer; }],
    ['foreign issuer signature', ({ enrollment, cert, publisher }) => { enrollment.certificate = cert(undefined, publisher); }],
    ['foreign issuer fingerprint', ({ enrollment, cert, seat }) => { enrollment.certificate = cert({ ...seat, issuer: digest() }); }],
    ['wrong signing purpose', ({ enrollment, cert, seat }) => { enrollment.certificate = cert({ ...seat, signing: { ...seat.signing, purpose: 'executor-signing' } }); }],
    ['wrong recipient purpose', ({ enrollment, cert, seat }) => { enrollment.certificate = cert({ ...seat, recipient: { ...seat.recipient, purpose: 'executor-recipient' } }); }],
    ['wrong key fingerprint', ({ enrollment, cert, seat }) => { enrollment.certificate = cert({ ...seat, signing: { ...seat.signing, kid: digest() } }); }],
    ['wrong handle fingerprint', ({ enrollment, cert, seat }) => { enrollment.certificate = cert({ ...seat, recipient: { ...seat.recipient, id: digest() } }); }],
    ['software assurance', ({ enrollment, cert, seat }) => { enrollment.certificate = cert(Object.assign(seat, { floor: 'software-fixture' })); }],
    ['wrong publisher signature', ({ enrollment, release, issuer }) => { enrollment.release = release(undefined, issuer); }],
    ['publisher-signed unpinned update', ({ enrollment, release, controls }) => {
      controls.installer.running = { ...controls.installer.running, digest: digest(), counter: 5 };
      enrollment.release = release(controls.installer.running);
    }],
    ['publisher and issuer endorse unpinned update', ({ seat, enrollment, cert, release }) => {
      const artifact = { ...seat.artifact, digest: digest(), counter: 5 };
      enrollment.certificate = cert({ ...seat, artifact });
      enrollment.release = release(artifact);
    }],
    ['copied enrollment with wrong identity', ({ enrollment, cert, seat }) => {
      enrollment.certificate = cert({ ...seat, identity: { ...seat.identity, principal: randomUUID() } });
    }],
  ])('refuses %s without using authority or custody', async (_label, mutate) => {
    const f = fixture();
    mutate(f);
    expect(await f.start()).toEqual(refusal);
    expect(f.calls).toEqual([]);
    expect(f.nonces).toEqual([]);
  });

  it('refuses malformed startup payloads and native platform mismatch', async () => {
    const f = fixture();
    const other = fixture(requester, linux);
    expect(await startV7FleetInstalledRole({ ...f.pins, bearer: digest() }, f.enrollment, f.sources)).toEqual(refusal);
    expect(await startV7FleetInstalledRole(f.pins, { ...f.enrollment, handle: f.seat.signing.id }, f.sources)).toEqual(refusal);
    expect(await startV7FleetInstalledRole(f.pins, f.enrollment, { ...f.sources, native: other.sources.native })).toEqual(refusal);
    expect(await startV7FleetInstalledRole({ ...f.pins, artifact: other.pins.artifact }, f.enrollment, f.sources)).toEqual(refusal);
    expect(f.calls).toEqual([]);
    expect(other.calls).toEqual([]);
  });

  it.each<[string, (f: Fixture) => void]>([
    ['lost signing key', ({ controls, seat }) => { controls.lost.add(seat.signing.id); }],
    ['lost recipient key', ({ controls, seat }) => { controls.lost.add(seat.recipient.id); }],
    ['copied native handle under the wrong UID', ({ controls }) => { controls.binding.uid++; }],
    ['copied handle backed by software', ({ controls }) => { controls.provenance = 'software-fixture'; }],
    ['wrapped recipient substituted for enclave', ({ controls, seat }) => {
      controls.describeAs.set(seat.recipient.id, { provenance: 'os-keystore-wrapped' });
    }],
    ['wrong native key under a copied handle', ({ controls, seat }) => {
      const { kid, spki } = makeKey();
      controls.describeAs.set(seat.signing.id, { kid, spki });
    }],
  ])('stops on %s without proof or replacement', async (_label, mutate) => {
    const f = fixture();
    mutate(f);
    expect(await f.start()).toEqual(stop);
    expect(f.calls[0]).toBe('describe');
    expectNoUse(f);
  });

  it('rejects native recipient metadata without a working private key, and wipes the returned buffer', async () => {
    const f = fixture();
    f.controls.wrongChallenge = true;
    expect(await f.start()).toEqual(stop);
    expect(f.opens.map((bytes) => Buffer.from(bytes))).toEqual([Buffer.alloc(32)]);
    expect(f.calls).not.toContain('sign');
    expect(f.calls).not.toContain('create');
  });

  it.each<[string, (body: Current) => Current]>([
    ['different tenant', (body) => ({ ...body, tenant: randomUUID() })],
    ['different installation', (body) => ({ ...body, installation: randomUUID() })],
    ['copied nonce', (body) => ({ ...body, nonce: digest() })],
    ['different head', (body) => ({ ...body, head: digest() })],
    ['stale epoch', (body) => ({ ...body, epoch: body.epoch - 1 })],
    ['future witness', (body) => ({ ...body, issuedAt: now + 1 })],
    ['expired witness', (body) => ({ ...body, expiresAt: now })],
    ['oversized freshness window', (body) => ({ ...body, expiresAt: now + 5_001 })],
  ])('stops before custody for a signed current roster observation with %s', async (_label, mutate) => {
    const f = fixture();
    f.controls.current = mutate;
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
  });

  it('rejects a witness signed by the wrong authority and rechecks monotonic time', async () => {
    const f = fixture();
    f.controls.witnessKey = f.owner;
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
    f.controls.witnessKey = makeKey();
    const g = fixture();
    const started = value(await g.start());
    const calls = [...g.calls];
    g.controls.host.now--;
    expect(await started.attest(g.operation)).toEqual(stop);
    expect(g.calls).toEqual(calls);
  });

  it('rejects stale epoch even when the pinned head is correct', async () => {
    const f = fixture();
    f.enrollment.certificate = f.cert({ ...f.seat, epoch: f.seat.epoch - 1 });
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
  });

  it('accepts a pinned successor only for the carried device and grant', async () => {
    const f = fixture(executor);
    f.enrollment.certificate = f.cert(f.activateRoster({ issued: f.issued, successor: f.next(f.grants[0]) }));
    const started = value(await f.start());
    expect(value(await started.attest(f.operation)).body.grant).toBe(f.grants[0]);
    const calls = [...f.calls];
    expect(await started.attest({ ...f.operation, device: f.peer.id })).toEqual(stop);
    expect(f.calls).toEqual(calls);
    const g = fixture();
    g.enrollment.certificate = g.cert(g.activateRoster({ issued: g.issued, successor: g.next(g.grants[1]) }));
    expect(await g.start()).toEqual(stop);
    expect(g.calls).toEqual([]);
  });

  it.each<[string, (f: Fixture) => NonNullable<History['successor']>]>([
    ['wrong predecessor', (f) => f.next(f.grants[0], digest())],
    ['unknown carried grant', (f) => f.next(digest())],
    ['wrong successor signer', (f) => f.next(f.grants[0], v7SignedDigest(f.issued), f.issuer)],
  ])('stops a pinned successor with %s', async (_label, successor) => {
    const f = fixture();
    f.enrollment.certificate = f.cert(f.activateRoster({ issued: f.issued, successor: successor(f) }));
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
  });

  it.each<[string, (f: Fixture) => History['issued']]>([
    ['foreign tenant', ({ makeIssued, issuance }) => makeIssued({ ...issuance, scope: { ...issuance.scope, tenant: randomUUID() } })],
    ['foreign owner', ({ makeIssued, issuance, issuer }) => makeIssued({ ...issuance, owner: issuer.spki })],
    ['expired roster', ({ makeIssued, issuance }) => makeIssued({ ...issuance, expiresAt: now })],
    ['wrong issuer signature', ({ issued }) => ({ ...issued, signature: Buffer.alloc(64).toString('base64url') })],
    ['wrong enrollment signature', ({ issued }) => ({ ...issued, body: { ...issued.body,
      possession: [Buffer.alloc(64).toString('base64url'), issued.body.possession[1]] } })],
    ['invalid audience point', ({ makeIssued, issuance, device, peer }) => makeIssued({ ...issuance, devices: [{ ...device, audience: Buffer.alloc(91).toString('base64url') }, peer] })],
    ['writer reuses issuer key', ({ makeIssued, issuance, issuer }) => makeIssued({ ...issuance, executor: { ...issuance.executor, writer: issuer.spki } })],
    ['reassigned requester namespace', ({ makeIssued, issuance, device, peer }) => makeIssued({ ...issuance, devices: [{ ...device, namespace: randomUUID() }, peer] })],
    ['reassigned requester reply key', ({ makeIssued, issuance, device, peer }) => makeIssued({ ...issuance, devices: [{ ...device, audience: makeKey().spki }, peer] })],
    ['downgraded requester assurance', ({ makeIssued, issuance, device, peer }) => makeIssued({ ...issuance, devices: [{ ...device, assurance: 'software-fixture' }, peer] })],
  ])('rejects pinned roster with %s', async (_label, candidate) => {
    const f = fixture();
    f.enrollment.certificate = f.cert(f.activateRoster({ issued: candidate(f) }));
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
  });

  it.each<[string, (f: Fixture) => void]>([
    ['foreign scope installation', ({ issuance }) => { issuance.scope.installation = randomUUID(); }],
    ['foreign executor ID', ({ issuance }) => { issuance.executor.id = randomUUID(); }],
    ['rotated signing key', ({ issuance }) => { issuance.executor.signing = makeKey().spki; }],
    ['rotated recipient key', ({ issuance }) => { issuance.executor.recipient = makeKey().spki; }],
  ])('rejects executor roster with %s', async (_label, change) => {
    const f = fixture(executor);
    change(f);
    f.enrollment.certificate = f.cert(f.activateRoster({ issued: f.makeIssued() }));
    expect(await f.start()).toEqual(stop);
    expect(f.calls).toEqual([]);
  });

  it('does not use a copied startup witness or a fresh witness for a different roster', async () => {
    const f = fixture();
    const started = value(await f.start());
    const calls = [...f.calls];
    const saved = await f.sources.observeRoster(digest());
    const stale = { ...f.sources, observeRoster: () => Promise.resolve(saved) };
    expect(await startV7FleetInstalledRole(f.pins, f.enrollment, stale)).toEqual(stop);
    f.controls.history.successor = f.next(f.grants[1]);
    expect(await started.attest(f.operation)).toEqual(stop);
    f.controls.history = { issued: f.issued };
    expect(await started.attest(f.operation)).toEqual(stop);
    expect(f.calls).toEqual(calls);
  });

  it('rechecks authority before key use and suppresses a late result on revocation', async () => {
    const f = fixture();
    const started = value(await f.start());
    f.calls.length = 0;
    f.controls.onNative = (operation) => { if (operation === 'describe') f.controls.history.successor = f.next(f.grants[1]); };
    expect(await started.attest(f.operation)).toEqual(stop);
    expect(f.calls).toEqual(['describe']);
    expectNoUse(f);
    const g = fixture();
    const next = value(await g.start());
    g.calls.length = 0;
    g.controls.onNative = (operation) => { if (operation === 'sign') g.controls.installer.running.counter++; };
    expect(await next.attest(g.operation)).toEqual(stop);
    expect(g.calls).toContain('sign');
    expect(g.calls).not.toContain('create');
  });
});
