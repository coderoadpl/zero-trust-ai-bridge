import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { describe, expect, it, vi } from 'vitest';

import { v7CanonicalBytes, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7PublicKey, v7Verify } from '../../v7-credentials.ts';
import { sealV7DataKey } from '../../v7-hpke.ts';
import type { V7HandlePurpose, V7HpkeOpen, V7KeyScope, V7KeyStoreFailure } from '../port.ts';
import { createMacosV7KeyStore, type SecureEnclaveProvider } from './backend.ts';

type Request = Parameters<SecureEnclaveProvider['perform']>[0];
type Binding = Request['binding'];
type Entry = Readonly<{ pair: CryptoKeyPair; tenantId: string; purpose: V7HandlePurpose; id: string; spki: string; kid: string }>;

const binding: Binding = {
  installationId: '4bfddc67-3ec0-4b51-a02d-9df489a85983', deviceId: '796e32eb-697e-4023-8059-287861fae631',
  uid: 502, accessGroup: 'TESTTEAM42.pl.coderoad.custody',
};
const tenantId = 'c993f343-6514-4d35-a3b6-ae63c6bdab4e';
const scope = <P extends V7HandlePurpose>(purpose: P, floor: V7KeyScope<P>['floor'] = 'hardware-required'): V7KeyScope<P> => ({ tenantId, purpose, floor });
const signing = scope('executor-signing');
const recipient = scope('executor-recipient');
const encoder = new TextEncoder();
const info = encoder.encode('v7 data key');
const aad = encoder.encode('v7 authenticated header');
const plaintext = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const payload = encoder.encode('local fixture signing input');
const refused = err('operation_refused');
const wrong = err('wrong_scope_or_purpose');
const lost = err('lost_handle');
const floorRefused = err('assurance_floor');
const invalid = err('invalid_input');
const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });

const value = <T>(result: Result<T, V7KeyStoreFailure>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};
const evidence = (entry: Entry, request: Request) => ({
  id: entry.id, spki: entry.spki, kid: entry.kid, binding: request.binding, scope: request.scope, provenance: 'secure-enclave',
});
type Evidence = ReturnType<typeof evidence>;
const tamper = (input: Uint8Array) => {
  const changed = Buffer.from(input);
  changed.writeUInt8(changed.readUInt8(0) ^ 1, 0);
  return changed;
};

const nativeFixture = () => {
  const entries = new Map<string, Entry>();
  const state = { binding: { ...binding }, hardware: true, unlocked: true, available: true };
  const effects: Request['operation'][] = [];
  const opened: Uint8Array[] = [];
  const perform = vi.fn(async (request: Request): Promise<unknown> => {
    if (JSON.stringify(request.binding) !== JSON.stringify(state.binding)) return wrong;
    if (!state.hardware || request.scope.floor === 'software-fixture') return floorRefused;
    if (!state.unlocked || !state.available) return refused;
    const isSigning = request.scope.purpose.endsWith('-signing');
    switch (request.operation) {
      case 'create': {
        const name = isSigning ? 'ECDSA' : 'ECDH';
        const pair = await crypto.subtle.generateKey({ name, namedCurve: 'P-256' }, false, isSigning ? ['sign'] : ['deriveBits']);
        const der = Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey));
        const kid = createHash('sha256').update(der).digest('base64url');
        const id = `${randomUUID()}.${kid}`;
        const entry = { ...request.scope, id, pair, spki: der.toString('base64url'), kid };
        entries.set(id, entry);
        effects.push('create');
        return ok(evidence(entry, request));
      }
      case 'describe':
      case 'sign':
      case 'open': {
        const entry = entries.get(request.id);
        if (entry === undefined) return lost;
        if (entry.id !== request.id) return lost;
        if (entry.tenantId !== request.scope.tenantId || entry.purpose !== request.scope.purpose) return wrong;
        if (request.operation === 'describe') return ok(evidence(entry, request));
        if (request.operation === 'sign' && isSigning) {
          effects.push('sign');
          return ok(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, entry.pair.privateKey, Buffer.from(request.bytes))));
        }
        if (request.operation !== 'open' || isSigning) return wrong;
        effects.push('open');
        const { enc, wrappedKey, info, aad } = request.input;
        try {
          const bytes = new Uint8Array(await suite.open({ recipientKey: entry.pair, enc: Buffer.from(enc), info: Buffer.from(info) }, Buffer.from(wrappedKey), Buffer.from(aad)));
          opened.push(bytes);
          return ok(bytes);
        } catch {
          return refused;
        }
      }
    }
  });
  return { entries, state, effects, opened, perform, store: createMacosV7KeyStore(binding, { perform }) };
};

const seal = async (spki: string, inputInfo = info, inputAad = aad, clear = plaintext): Promise<V7HpkeOpen> => {
  const key = createPublicKey({ key: Buffer.from(spki, 'base64url'), format: 'der', type: 'spki' });
  return { ...await sealV7DataKey(key, inputInfo, inputAad, clear), info: inputInfo, aad: inputAad };
};

const alterEvidence = (fixture: ReturnType<typeof nativeFixture>, change: (raw: Evidence) => unknown) => createMacosV7KeyStore(binding, {
  async perform(request) {
    const expected = [...fixture.entries.values()].find((entry) => request.operation !== 'create' && entry.id === request.id);
    if (expected !== undefined && request.operation === 'describe') return ok(change(evidence(expected, request)));
    return fixture.perform(request);
  },
});

const signingPurposes = ['owner-signing', 'agent-signing', 'executor-signing'] as const;
const recipientPurposes = ['owner-review', 'agent-reply', 'executor-recipient'] as const;

describe('macOS v7 custody adapter', () => {
  it.each(signingPurposes)('pins canonical SPKI and returns independently verifiable P1363 for %s', async (purpose) => {
    const { store, perform } = nativeFixture();
    const scoped = scope(purpose);
    const handle = value(await store.create(scoped));
    expect(handle).toMatchObject({ purpose, assurance: 'hardware-backed' });
    expect(handle.id).toMatch(new RegExp(`^[^.]+\\.${handle.kid}$`, 'u'));
    expect(v7PublicKey(tenantId, purpose, handle.spki)?.kid).toBe(handle.kid);
    expect(value(await createMacosV7KeyStore(binding, { perform }).describe(handle.id, scoped))).toEqual(handle);
    const body = { message: 'synthetic', sequence: 3 };
    const bytes = v7CanonicalBytes([v7Protocol, 'intent', tenantId, body]);
    const sig = value(await store.sign(handle.id, scoped, bytes));
    expect(sig).toHaveLength(64);
    const record = { format: 7, kind: 'intent', body, signature: Buffer.from(sig).toString('base64url') } as const;
    expect(v7Verify(record, tenantId, purpose, handle.spki)).toBe(true);
    expect(v7Verify({ ...record, signature: tamper(sig).toString('base64url') }, tenantId, purpose, handle.spki)).toBe(false);
    expect(perform.mock.calls.at(-1)?.[0]).toMatchObject({ operation: 'sign', bytes: new Uint8Array(bytes.length) });
  });

  it.each(recipientPurposes)('preserves the Z11 HPKE inputs for %s under both hardware profiles', async (purpose) => {
    const { store, opened, perform } = nativeFixture();
    const scoped = scope(purpose, 'hardware-signer-with-wrapped-recipient');
    const handle = value(await store.create(scoped));
    const input = await seal(handle.spki);
    expect(value(await store.open(handle.id, scoped, input))).toEqual(plaintext);
    expect(value(await store.open(handle.id, scope(purpose), input))).toEqual(plaintext);
    expect(opened).toEqual([new Uint8Array(32), new Uint8Array(32)]);
    expect(info).toEqual(encoder.encode('v7 data key'));
    expect(aad).toEqual(encoder.encode('v7 authenticated header'));
    expect(perform.mock.calls.map(([r]) => r.operation)).toEqual(['create', 'describe', 'open', 'describe', 'open']);
  });

  it('opens the frozen Z11 RFC 9180 vector through the synthetic native boundary', async () => {
    const { entries, store } = nativeFixture();
    const hex = (text: string) => Buffer.from(text, 'hex');
    const pair = await suite.kem.deriveKeyPair(hex('a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3'));
    const der = Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey));
    const kid = createHash('sha256').update(der).digest('base64url');
    const id = `${randomUUID()}.${kid}`;
    entries.set(id, { ...recipient, id, pair, spki: der.toString('base64url'), kid });
    const input = {
      enc: hex('04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0').toString('base64url'),
      wrappedKey: hex('58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f').toString('base64url'),
      info: hex('4f6465206f6e2061204772656369616e2055726e'),
      aad: hex('436f756e742d30'),
    };
    const opened = value(await store.open(id, recipient, input));
    expect(Buffer.from(opened).toString('utf8')).toBe('Beauty is truth, truth beauty');
    expect(await store.open(id, recipient, { ...input, aad: tamper(input.aad) })).toEqual(refused);
  });

  it('authenticates all four HPKE fields and the exact recipient', async () => {
    const { store } = nativeFixture();
    const handle = value(await store.create(recipient));
    const other = value(await store.create(recipient));
    const input = await seal(handle.spki);
    for (const changed of [
      { ...input, enc: (await seal(handle.spki)).enc },
      { ...input, wrappedKey: tamper(Buffer.from(input.wrappedKey, 'base64url')).toString('base64url') },
      { ...input, aad: tamper(input.aad) },
      { ...input, info: tamper(input.info) },
    ]) {
      expect(await store.open(handle.id, recipient, changed)).toEqual(refused);
    }
    expect(await store.open(other.id, recipient, input)).toEqual(refused);
    expect(value(await store.open(handle.id, recipient, input))).toEqual(plaintext);
  });

  it('bounds and snapshots mutable input before awaiting the provider', async () => {
    const fixture = nativeFixture();
    const s = value(await fixture.store.create(signing));
    const r = value(await fixture.store.create(recipient));
    const ctx = new Uint8Array(32 * 1024).fill(7);
    const clear = new Uint8Array(32 * 1024).fill(9);
    const hpke = await seal(r.spki, ctx, ctx, clear);
    const mutable = encoder.encode('snapshot');
    const original = Uint8Array.from(mutable);
    const signed = fixture.store.sign(s.id, signing, mutable);
    const opened = fixture.store.open(r.id, recipient, hpke);
    mutable.fill(1);
    ctx.fill(2);
    const key = { key: createPublicKey({ key: Buffer.from(s.spki, 'base64url'), type: 'spki', format: 'der' }), dsaEncoding: 'ieee-p1363' } as const;
    expect(verify('sha256', original, key, value(await signed))).toBe(true);
    expect(value(await opened)).toEqual(clear);
    expect(ctx.every((byte) => byte === 2)).toBe(true);
    expect(fixture.opened[0]).toEqual(new Uint8Array(clear.length));
    const minimum = await seal(r.spki, new Uint8Array(), new Uint8Array(), Uint8Array.of(9));
    expect(value(await fixture.store.open(r.id, recipient, minimum))).toEqual(Uint8Array.of(9));
  });

  it('refuses malformed binding, scoping, handles, and input before calling native code', async () => {
    const { store, perform } = nativeFixture();
    const handle = value(await store.create(signing));
    const r = value(await store.create(recipient));
    const hpke = await seal(r.spki);
    perform.mockClear();
    const unconfigured = createMacosV7KeyStore({ ...binding, uid: 0 }, { perform });
    expect(await unconfigured.create(signing)).toEqual(invalid);
    expect(await unconfigured.describe(handle.id, signing)).toEqual(invalid);
    expect(await unconfigured.sign(handle.id, signing, payload)).toEqual(invalid);
    expect(await unconfigured.open(r.id, recipient, hpke)).toEqual(invalid);
    expect(await store.create({ ...signing, tenantId: 'unordered' })).toEqual(invalid);
    expect(await store.create(scope('executor-signing', 'software-fixture'))).toEqual(floorRefused);
    expect(await store.describe(handle.id, scope('executor-signing', 'software-fixture'))).toEqual(floorRefused);
    expect(await store.describe(handle.id, { ...signing, tenantId: 'invalid' })).toEqual(invalid);
    expect(await store.describe(`${handle.id}==`, signing)).toEqual(invalid);
    expect(await store.describe(`${handle.id.slice(0, -1)}B`, signing)).toEqual(invalid);
    expect(await store.describe(`${binding.deviceId.replace('-4', '-1')}.${handle.kid}`, signing)).toEqual(invalid);
    expect(await store.sign('not a handle', signing, payload)).toEqual(invalid);
    expect(await store.open('not a handle', recipient, hpke)).toEqual(invalid);
    expect(await Reflect.apply(store.sign.bind(store), undefined, [r.id, recipient, payload])).toEqual(wrong);
    expect(await Reflect.apply(store.open.bind(store), undefined, [handle.id, signing, hpke])).toEqual(wrong);
    expect(await Reflect.apply(store.sign.bind(store), undefined, [handle.id, signing, 'not bytes'])).toEqual(invalid);
    expect(await store.sign(handle.id, signing, new Uint8Array(v7MaxWireBytes + 1))).toEqual(invalid);
    for (const changed of [
      { ...hpke, extra: true },
      { ...hpke, enc: `${hpke.enc}=` },
      { ...hpke, enc: Buffer.alloc(65, 2).toString('base64url') },
      { ...hpke, wrappedKey: Buffer.alloc(16).toString('base64url') },
      { ...hpke, wrappedKey: Buffer.alloc(32 * 1024 + 17).toString('base64url') },
      { ...hpke, info: new Uint8Array(32 * 1024 + 1) },
      { ...hpke, aad: 'not bytes' },
    ]) {
      expect(await Reflect.apply(store.open.bind(store), undefined, [r.id, recipient, changed])).toEqual(invalid);
    }
    const point = Buffer.alloc(65);
    point[0] = 4;
    expect(await store.open(r.id, recipient, { ...hpke, enc: point.toString('base64url') })).toEqual(refused);
    expect(perform).not.toHaveBeenCalled();
  });

  it('inspects native evidence independently before any sign or open', async () => {
    const fixture = nativeFixture();
    const handle = value(await fixture.store.create(signing));
    const r = value(await fixture.store.create(recipient));
    const input = await seal(r.spki);
    const initialEffects = [...fixture.effects];
    const alteredDer = Buffer.from(handle.spki, 'base64url');
    alteredDer[1] = 0;
    const nonP256 = Buffer.from(handle.spki, 'base64url');
    nonP256[22] = 6;
    const cases: ReadonlyArray<readonly [(raw: Evidence) => unknown, Result<never, string>]> = [
      [(raw) => ({ ...raw, binding: { ...binding, installationId: tenantId } }), wrong],
      [(raw) => ({ ...raw, binding: { ...binding, deviceId: tenantId } }), wrong],
      [(raw) => ({ ...raw, binding: { ...binding, uid: 503 } }), wrong],
      [(raw) => ({ ...raw, binding: { ...binding, accessGroup: 'WRONG.group' } }), wrong],
      [(raw) => ({ ...raw, scope: { ...raw.scope, tenantId: binding.installationId } }), wrong],
      [(raw) => ({ ...raw, scope: { ...raw.scope, purpose: 'owner-signing' } }), wrong],
      [(raw) => ({ ...raw, scope: { ...raw.scope, floor: 'software-fixture' } }), floorRefused],
      [(raw) => ({ ...raw, provenance: 'os-keystore-wrapped' }), floorRefused],
      [(raw) => ({ ...raw, provenance: 'software-fixture' }), floorRefused],
      [(raw) => ({ ...raw, id: `${randomUUID()}.${raw.kid}` }), lost],
      [(raw) => ({ ...raw, privateKey: 'secret' }), refused],
      [(raw) => ({ ...raw, kid: Buffer.alloc(32, 4).toString('base64url') }), refused],
      [(raw) => ({ ...raw, spki: alteredDer.toString('base64url') }), refused],
      [(raw) => ({ ...raw, spki: nonP256.toString('base64url') }), refused],
      [(raw) => ({ ...raw, spki: r.spki, kid: r.kid }), refused],
    ];
    for (const [change, failure] of cases) expect(await alterEvidence(fixture, change).sign(handle.id, signing, payload)).toEqual(failure);
    expect(await alterEvidence(fixture, (raw) => ({ ...raw, provenance: 'os-keystore-wrapped' })).open(r.id, recipient, input)).toEqual(floorRefused);
    const mintedMismatch = createMacosV7KeyStore(binding, {
      perform(request) {
        const entry = fixture.entries.get(handle.id);
        if (entry === undefined) throw new Error('test key missing');
        return Promise.resolve(ok({ ...evidence(entry, request), id: `${randomUUID()}.${r.kid}` }));
      },
    });
    expect(await mintedMismatch.create(signing)).toEqual(refused);
    expect(fixture.effects).toEqual(initialEffects);
  });

  it('refuses wrong scope, key loss, swapped handles, and unavailable hardware without replacement', async () => {
    const { store, perform, state, effects, entries } = nativeFixture();
    const h = value(await store.create(signing));
    const replacement = value(await store.create(signing));
    const moved = createMacosV7KeyStore({ ...binding, deviceId: tenantId }, { perform });
    expect(await moved.sign(h.id, signing, payload)).toEqual(wrong);
    expect(await store.sign(h.id, { ...signing, tenantId: binding.installationId }, payload)).toEqual(wrong);
    expect(await store.sign(h.id, scope('owner-signing'), payload)).toEqual(wrong);
    state.unlocked = false;
    expect(await store.describe(h.id, signing)).toEqual(refused);
    expect(await store.sign(h.id, signing, payload)).toEqual(refused);
    state.unlocked = true;
    state.available = false;
    expect(await store.describe(h.id, signing)).toEqual(refused);
    state.available = true;
    expect(value(await store.describe(h.id, signing))).toEqual(h);
    state.hardware = false;
    expect(await store.create(signing)).toEqual(floorRefused);
    expect(await store.sign(h.id, signing, payload)).toEqual(floorRefused);
    state.hardware = true;
    const swapped = entries.get(replacement.id);
    if (swapped === undefined) throw new Error('test replacement missing');
    entries.set(h.id, swapped);
    expect(await store.sign(h.id, signing, payload)).toEqual(lost);
    entries.delete(h.id);
    expect(await store.describe(h.id, signing)).toEqual(lost);
    expect(await store.sign(h.id, signing, payload)).toEqual(lost);
    expect(effects).toEqual(['create', 'create']);
  });

  it('rechecks native state across the preflight-to-effect boundary', async () => {
    const { store, perform, state, effects } = nativeFixture();
    const h = value(await store.create(signing));
    const r = value(await store.create(recipient));
    const input = await seal(r.spki);
    const phased = createMacosV7KeyStore(binding, {
      async perform(request) {
        if (request.operation === 'sign') state.binding.uid += 1;
        if (request.operation === 'open') state.unlocked = false;
        return perform(request);
      },
    });
    expect(await phased.sign(h.id, signing, payload)).toEqual(wrong);
    state.binding.uid = binding.uid;
    expect(await phased.open(r.id, recipient, input)).toEqual(refused);
    expect(effects).toEqual(['create', 'create']);
  });

  it('maps malformed results and throws to closed errors, rejects bad signatures, wipes rejected plaintext', async () => {
    const { store, perform } = nativeFixture();
    const h = value(await store.create(signing));
    const r = value(await store.create(recipient));
    const input = await seal(r.spki);
    const malicious = (output: unknown) => createMacosV7KeyStore(binding, {
      perform: (request) => request.operation === 'describe' ? perform(request) : Promise.resolve(output),
    });
    expect(await malicious({ ok: false, error: 'raw-secret-detail' }).sign(h.id, signing, payload)).toEqual(refused);
    expect(await malicious({ ...err('lost_handle'), detail: 'raw-secret-detail' }).sign(h.id, signing, payload)).toEqual(refused);
    expect(await malicious(ok('not bytes')).sign(h.id, signing, payload)).toEqual(refused);
    expect(await malicious(ok(new Uint8Array(63))).sign(h.id, signing, payload)).toEqual(refused);
    expect(await malicious(ok(new Uint8Array(64))).sign(h.id, signing, payload)).toEqual(refused);
    expect(await malicious(ok('not bytes')).open(r.id, recipient, input)).toEqual(refused);
    const wrongLength = new Uint8Array(33).fill(7);
    expect(await malicious(ok(wrongLength)).open(r.id, recipient, input)).toEqual(refused);
    expect(wrongLength).toEqual(new Uint8Array(33));
    const throwing = createMacosV7KeyStore(binding, { perform: () => { throw new Error('raw-secret-detail'); } });
    expect(await throwing.create(signing)).toEqual(refused);
    expect(await throwing.open(r.id, recipient, input)).toEqual(refused);
    const misplaced = new Uint8Array(32).fill(7);
    expect(await malicious({ ...ok(misplaced), extra: true }).open(r.id, recipient, input)).toEqual(refused);
    expect(misplaced).toEqual(new Uint8Array(32));
    expect(await malicious({ ok: true, extra: true }).open(r.id, recipient, input)).toEqual(refused);
    const overridden = new Uint8Array(32).fill(7);
    vi.spyOn(overridden, 'fill').mockImplementationOnce(() => { throw new Error('raw-secret-detail'); });
    expect(value(await malicious(ok(overridden)).open(r.id, recipient, input))).toEqual(new Uint8Array(32).fill(7));
    expect(Uint8Array.from(overridden)).toEqual(new Uint8Array(32));
  });

  it('keeps the native fixture attended, without a listener or a software key path', () => {
    const template = readFileSync(new URL('../../../../ops/launchd/v7/ztab-v7-custody.plist.template', import.meta.url), 'utf8');
    const native = readFileSync(new URL('../../../../ops/launchd/v7/secure-enclave-provider.swift', import.meta.url), 'utf8');
    expect(template).toMatch(/<key>LimitLoadToSessionType<\/key>\s*<string>Aqua<\/string>/u);
    expect(template).toMatch(/<key>RunAtLoad<\/key>\s*<false\/>/u);
    expect(template).toMatch(/<key>KeepAlive<\/key>\s*<false\/>/u);
    expect(template).toMatch(/<key>HardResourceLimits<\/key>\s*<dict>\s*<key>Core<\/key>\s*<integer>0<\/integer>/u);
    expect(template).not.toMatch(/<key>(Sockets|MachServices|EnvironmentVariables|UserName)<\/key>/u);
    expect(native).toContain('kSecAttrTokenIDSecureEnclave');
    expect(native).toContain('kSecAttrAccessibleWhenUnlockedThisDeviceOnly');
    expect(native).toContain('authentication.interactionNotAllowed = true');
    expect(native).not.toMatch(/SecKeyCopyExternalRepresentation\(key[,)]|\bprint\(|\bNSLog\(/u);
  });
});
