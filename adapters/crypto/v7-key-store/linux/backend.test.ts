import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { describe, expect, it, vi } from 'vitest';

import { v7CanonicalBytes, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { checkV7HpkeVector, sealV7DataKey } from '../../v7-hpke.ts';
import type { V7HandlePurpose, V7HpkeOpen, V7KeyScope, V7KeyStoreFailure } from '../port.ts';
import { createLinuxV7KeyStore, type LinuxTpmProvider } from './backend.ts';

const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest();
const encoded = (length: number, byte = 0) => Buffer.alloc(length, byte).toString('base64url');
const tenantId = 'c993f343-6514-4d35-a3b6-ae63c6bdab4e';
const anotherTenant = '1993f343-6514-4d35-a3b6-ae63c6bdab4e';
const binding = { installationId: 'ded9612b-6e8b-4aba-be59-dfc89426adfd', deviceId: encoded(32, 1), effectiveUid: 511 };
const scope = <P extends V7HandlePurpose>(purpose: P): V7KeyScope<P> => ({ tenantId, purpose, floor: 'hardware-required' });
const signing = scope('executor-signing');
const message = v7CanonicalBytes([v7Protocol, 'intent', tenantId, { id: 'linux custody conformance' }]);
const value = <T>(result: Result<T, V7KeyStoreFailure>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};

const makePair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const toSpki = (pair: ReturnType<typeof makePair>) => pair.publicKey.export({ format: 'der', type: 'spki' });
const importSpki = (spki: string) => createPublicKey({ format: 'der', type: 'spki', key: Buffer.from(spki, 'base64url') });
const bytesFor = { format: 'der', type: 'spki' } as const;
const p1363 = { dsaEncoding: 'ieee-p1363' } as const;

type Request = Parameters<LinuxTpmProvider['create']>[0];
type Selection = Parameters<LinuxTpmProvider['sign']>[0];
type Evidence = ReturnType<typeof evidenceFor>;
const evidenceFor = (request: Request, key = makePair()) => {
  const spki = toSpki(key);
  const kid = hash(spki).toString('base64url');
  return { ...request, id: kid, kid, spki: spki.toString('base64url'), provenance: 'tpm2-generated-fixed' as const };
};

const synthetic = () => {
  const entries = new Map<string, { evidence: Evidence; key: ReturnType<typeof makePair> }>();
  const lookup = (request: Selection) => {
    const entry = entries.get(request.id);
    if (entry === undefined) return err('lost_handle' as const);
    const { evidence } = entry;
    if (evidence.installationId !== request.installationId || evidence.effectiveUid !== request.effectiveUid ||
      evidence.deviceId !== request.deviceId || evidence.tenantId !== request.tenantId || evidence.purpose !== request.purpose) {
      return err('wrong_scope_or_purpose' as const);
    }
    if (evidence.floor !== request.floor) return err('assurance_floor' as const);
    return ok(entry);
  };
  const provider = {
    create: vi.fn<LinuxTpmProvider['create']>((request) => {
      const key = makePair();
      const evidence = evidenceFor(request, key);
      entries.set(evidence.id, { key, evidence });
      return Promise.resolve(ok(evidence));
    }),
    describe: vi.fn<LinuxTpmProvider['describe']>((request) => {
      const found = lookup(request);
      return Promise.resolve(found.ok ? ok(found.value.evidence) : found);
    }),
    sign: vi.fn<LinuxTpmProvider['sign']>((request, digest) => {
      const found = lookup(request);
      if (!found.ok) return Promise.resolve(found);
      expect(digest).toEqual(hash(message));
      const signature = sign('sha256', message, { key: found.value.key.privateKey, ...p1363 }).toString('base64url');
      return Promise.resolve(ok({ evidence: found.value.evidence, signature }));
    }),
  } satisfies LinuxTpmProvider;
  return { provider, entries, store: createLinuxV7KeyStore(binding, provider) };
};

const invalid = err('invalid_input' as const);
const wrong = err('wrong_scope_or_purpose' as const);
const floor = err('assurance_floor' as const);
const lost = err('lost_handle' as const);
const refused = err('operation_refused' as const);

const untrusted = (input: unknown): never => {
  throw input;
};

describe('Linux TPM custody boundary (synthetic provider)', () => {
  it.each(['owner-signing', 'agent-signing', 'executor-signing'] as const)('uses the exact SPKI, KID and P1363 for %s without caching the device', async (purpose) => {
    const { provider, store } = synthetic();
    const selected = scope(purpose);
    const handle = value(await store.create(selected));
    expect(handle).toEqual({ purpose, assurance: 'hardware-backed', kid: handle.id, spki: handle.spki, id: handle.id });
    expect(hash(Buffer.from(handle.spki, 'base64url')).toString('base64url')).toBe(handle.kid);
    const publicKey = importSpki(handle.spki);
    expect(publicKey.export(bytesFor).toString('base64url')).toBe(handle.spki);
    expect(publicKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1');
    const reopened = createLinuxV7KeyStore(binding, provider);
    expect(await reopened.describe(handle.id, selected)).toEqual(ok(handle));
    const signature = value(await reopened.sign(handle.id, selected, message));
    expect(signature).toHaveLength(64);
    expect(verify('sha256', message, { key: publicKey, ...p1363 }, signature)).toBe(true);
    expect(verify('sha256', Buffer.concat([message, Buffer.of(1)]), { key: publicKey, ...p1363 }, signature)).toBe(false);
    expect(provider.create).toHaveBeenCalledTimes(1);
    expect(provider.describe).toHaveBeenCalledTimes(2);
    expect(provider.sign).toHaveBeenCalledTimes(1);
    expect(provider.sign.mock.calls[0]?.[1]).toEqual(Buffer.alloc(32));
  });

  it('snapshots bytes and binding before awaiting native preflight, and preserves caller-owned bytes', async () => {
    const { provider } = synthetic();
    const mutableBinding = { ...binding };
    const store = createLinuxV7KeyStore(mutableBinding, provider);
    const handle = value(await store.create(signing));
    const bytes = Uint8Array.from(message);
    const underlying = provider.describe.getMockImplementation();
    expect(underlying).toBeDefined();
    provider.describe.mockImplementationOnce(async (request) => {
      expect(Object.isFrozen(request)).toBe(true);
      mutableBinding.effectiveUid += 1;
      bytes.fill(1);
      return underlying?.(request) ?? refused;
    });
    expect((await store.sign(handle.id, signing, bytes)).ok).toBe(true);
    expect(bytes).toEqual(new Uint8Array(message.length).fill(1));
    expect(await store.describe(handle.id, signing)).toEqual(ok(handle));
    const callerBytes = Uint8Array.from(message);
    provider.sign.mockResolvedValueOnce(refused);
    expect(await store.sign(handle.id, signing, callerBytes)).toEqual(refused);
    expect(callerBytes).toEqual(message);
    expect(provider.sign.mock.calls.at(-1)?.[1]).toEqual(Buffer.alloc(32));
  });

  it('refuses cross-tenant, cross-purpose, changed floor, identity changes and lost handles before signing', async () => {
    const { provider, entries, store } = synthetic();
    const handle = value(await store.create(signing));
    const alternateFloor = { ...signing, floor: 'hardware-signer-with-wrapped-recipient' } as const;
    expect(await store.sign(handle.id, { ...signing, tenantId: anotherTenant }, message)).toEqual(wrong);
    expect(await store.sign(handle.id, scope('owner-signing'), message)).toEqual(wrong);
    expect(await store.sign(handle.id, alternateFloor, message)).toEqual(floor);
    for (const changed of [{ installationId: anotherTenant }, { deviceId: encoded(32) }, { effectiveUid: 514 }]) {
      const moved = createLinuxV7KeyStore({ ...binding, ...changed }, provider);
      expect(await moved.describe(handle.id, signing)).toEqual(wrong);
      expect(await moved.sign(handle.id, signing, message)).toEqual(wrong);
    }
    entries.delete(handle.id);
    expect(await store.describe(handle.id, signing)).toEqual(lost);
    expect(await store.sign(handle.id, signing, message)).toEqual(lost);
    expect(provider.create).toHaveBeenCalledTimes(1);
    expect(provider.sign).not.toHaveBeenCalled();
    const next = value(await store.create(alternateFloor));
    expect(next.assurance).toBe('hardware-backed');
    expect((await store.sign(next.id, alternateFloor, message)).ok).toBe(true);
  });

  it('rejects malformed or mismatched native evidence before the private effect', async () => {
    const { provider, store } = synthetic();
    const handle = value(await store.create(signing));
    const evidence = value(await provider.describe({ ...binding, ...signing, floor: 'hardware-required', id: handle.id }));
    const invalidPoint = Buffer.from(evidence.spki, 'base64url');
    invalidPoint.fill(0, 27);
    const malformedPrefix = Buffer.from(evidence.spki, 'base64url');
    malformedPrefix[0] = 0;
    const other = evidenceFor(evidence);
    const cases = [
      [{ installationId: anotherTenant }, wrong], [{ deviceId: encoded(32, 2) }, wrong],
      [{ effectiveUid: 999 }, wrong], [{ tenantId: anotherTenant }, wrong], [{ purpose: 'owner-signing' }, wrong],
      [{ floor: 'hardware-signer-with-wrapped-recipient' }, floor],
      [{ kid: other.kid }, refused], [{ id: other.id }, refused], [{ spki: other.spki }, refused],
      [{ spki: invalidPoint.toString('base64url') }, refused], [{ spki: malformedPrefix.toString('base64url') }, refused],
    ] as const;
    for (const [patch, refusal] of cases) {
      Reflect.apply(provider.describe.mockResolvedValueOnce.bind(provider.describe), undefined, [ok({ ...evidence, ...patch })]);
      expect(await store.sign(handle.id, signing, message)).toEqual(refusal);
    }
    for (const malformed of [
      ok({ ...evidence, provenance: 'os-keystore-wrapped' }), ok({ ...evidence, privateKey: 'secret' }),
      ok({ ...evidence, spki: `${evidence.spki}=` }), ok({ ...evidence, kid: `${evidence.kid}=` }),
      { ok: false, error: 'TPM error leaking secret' }, null,
    ]) {
      Reflect.apply(provider.describe.mockResolvedValueOnce.bind(provider.describe), undefined, [malformed]);
      expect(await store.sign(handle.id, signing, message)).toEqual(refused);
    }
    expect(provider.sign).not.toHaveBeenCalled();
  });

  it('does not trust native create failures, spoofed provenance or inconsistent key identifiers', async () => {
    const { provider, store } = synthetic();
    const evidence = evidenceFor({ ...binding, ...signing, floor: 'hardware-required' });
    provider.create.mockResolvedValueOnce(floor).mockResolvedValueOnce(ok({ ...evidence, id: encoded(32) }));
    expect(await store.create(signing)).toEqual(floor);
    expect(await store.create(signing)).toEqual(refused);
    Reflect.apply(provider.create.mockResolvedValueOnce.bind(provider.create), undefined, [ok({ ...evidence, provenance: 'software-fixture' })]);
    expect(await store.create(signing)).toEqual(refused);
    provider.create.mockImplementationOnce(() => untrusted(new Error('sealed seed')));
    expect(await store.create(signing)).toEqual(refused);
  });

  it('validates evidence again after native signing and independently verifies its P1363 output', async () => {
    const { provider, store, entries } = synthetic();
    const handle = value(await store.create(signing));
    const entry = entries.get(handle.id);
    if (entry === undefined) throw new Error('test fixture did not create an entry');
    const { key, evidence } = entry;
    const exact = sign('sha256', message, { key: key.privateKey, ...p1363 }).toString('base64url');
    const wrongKey = sign('sha256', message, { key: makePair().privateKey, ...p1363 }).toString('base64url');
    const der = sign('sha256', message, key.privateKey).toString('base64url');
    const changed = Buffer.from(message);
    changed[0] = 0;
    const wrongMessage = sign('sha256', changed, { key: key.privateKey, ...p1363 }).toString('base64url');
    provider.sign.mockResolvedValueOnce(ok({ evidence: { ...evidence, deviceId: encoded(32, 3) }, signature: exact }));
    expect(await store.sign(handle.id, signing, message)).toEqual(wrong);
    for (const signature of [wrongKey, wrongMessage, der, `${exact}=`, encoded(64)]) {
      provider.sign.mockResolvedValueOnce(ok({ evidence, signature }));
      expect(await store.sign(handle.id, signing, message)).toEqual(refused);
    }
    provider.sign.mockRejectedValueOnce(new Error('authorization material'));
    expect(await store.sign(handle.id, signing, message)).toEqual(refused);
    expect(provider.sign.mock.calls.every(([, digest]) => digest.every((byte) => byte === 0))).toBe(true);
  });

  it('rejects invalid parameters before invoking the TPM', async () => {
    const { provider, store } = synthetic();
    const id = encoded(32);
    const invalidScope = { ...signing, tenantId: tenantId.toUpperCase() };
    const invalidBinding = createLinuxV7KeyStore({ ...binding, effectiveUid: 0 }, provider);
    expect(await invalidBinding.create(signing)).toEqual(invalid);
    expect(await store.create(invalidScope)).toEqual(invalid);
    expect(await store.create({ ...signing, floor: 'software-fixture' })).toEqual(floor);
    expect(await store.describe('copied-filename/..', signing)).toEqual(invalid);
    expect(await store.describe(id, invalidScope)).toEqual(invalid);
    expect(await store.sign(`${id.slice(0, -1)}B`, signing, message)).toEqual(invalid);
    expect(await store.sign(id, signing, new Uint8Array(v7MaxWireBytes + 1))).toEqual(invalid);
    expect(await store.sign(id, invalidScope, message)).toEqual(invalid);
    expect(await Reflect.apply(store.sign.bind(store), undefined, [id, scope('agent-reply'), message])).toEqual(wrong);
    const detached = new Uint8Array(4);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    expect(await store.sign(id, signing, detached)).toEqual(refused);
    expect(provider.create).not.toHaveBeenCalled();
    expect(provider.describe).not.toHaveBeenCalled();
    expect(provider.sign).not.toHaveBeenCalled();
  });

  it('does not admit either native recipient profile even for a valid Z11 HPKE ciphertext', async () => {
    const { provider, store } = synthetic();
    expect(await checkV7HpkeVector()).toBe(true);
    const key = makePair();
    const id = hash(toSpki(key)).toString('base64url');
    const info = Buffer.from('v7 data key');
    const aad = Buffer.from('v7 authenticated header');
    const payload = new Uint8Array(32).fill(5);
    const input: V7HpkeOpen = { ...await sealV7DataKey(key.publicKey, info, aad, payload), info, aad };
    const invalidBinding = createLinuxV7KeyStore({ ...binding, installationId: 'unprovisioned' }, provider);
    expect(await invalidBinding.open(id, scope('owner-review'), input)).toEqual(invalid);
    for (const purpose of ['owner-review', 'agent-reply', 'executor-recipient'] as const) {
      const selected = scope(purpose);
      for (const profile of ['hardware-required', 'hardware-signer-with-wrapped-recipient', 'software-fixture'] as const) {
        expect(await store.create({ ...selected, floor: profile })).toEqual(floor);
        expect(await store.describe(id, { ...selected, floor: profile })).toEqual(floor);
        expect(await store.open(id, { ...selected, floor: profile }, input)).toEqual(floor);
      }
      expect(await store.open('not-a-handle', selected, input)).toEqual(invalid);
      expect(await store.open(id, { ...selected, tenantId: 'wrong' }, input)).toEqual(invalid);
      expect(await Reflect.apply(store.open.bind(store), undefined, [id, signing, input])).toEqual(wrong);
    }
    expect(provider.create).not.toHaveBeenCalled();
    expect(provider.describe).not.toHaveBeenCalled();
    expect(provider.sign).not.toHaveBeenCalled();
  });

  it('ships native and systemd contracts without transport or software key generation', () => {
    const unit = readFileSync(new URL('../../../../ops/systemd/v7/ztab-v7-custody.service.template', import.meta.url), 'utf8');
    for (const setting of [
      'ExecStart=/usr/libexec/ztab-v7-custody', 'User=ztab-v7-custody', 'Group=ztab-v7-custody', 'StateDirectoryMode=0700',
      'UMask=0077', 'NoNewPrivileges=yes', 'DevicePolicy=closed', 'DeviceAllow=/dev/tpmrm0 rw', 'PrivateDevices=no',
      'PrivateNetwork=yes', 'SystemCallFilter=~@network-io', 'LimitCORE=0', 'MemorySwapMax=0', 'TSS2_LOG=all+NONE',
    ]) expect(unit).toContain(setting);
    expect(unit).not.toMatch(/^(?:Listen|Sockets=|SupplementaryGroups=)/mu);
    const native = readFileSync(new URL('../../../../ops/systemd/v7/tpm-provider.c', import.meta.url), 'utf8');
    for (const operation of ['Esys_Create(', 'Esys_Load(', 'Esys_ReadPublic(', 'Esys_Sign(', 'Tss2_Tcti_Device_Init(',
      'TPMA_OBJECT_FIXEDTPM', 'TPMA_OBJECT_FIXEDPARENT', 'TPMA_OBJECT_SENSITIVEDATAORIGIN', 'PR_SET_DUMPABLE', 'RENAME_NOREPLACE']) {
      expect(native).toContain(operation);
    }
    expect(native).not.toMatch(/\b(?:socket|system|popen|execve|EVP_PKEY_keygen)\(/u);
  });
});
