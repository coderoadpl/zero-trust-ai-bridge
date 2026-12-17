import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { uuidSchema } from '#core/domain/primitives.ts';
import type { Result } from '#core/domain/result.ts';

import { createMemoryV7KeyStore } from './memory.ts';
import type {
  V7HandlePurpose, V7HpkeOpen, V7HpkePurpose, V7KeyAssurance, V7KeyFloor, V7KeyHandle, V7KeyScope, V7KeyStore,
  V7KeyStoreFailure, V7SigningPurpose,
} from './port.ts';

const tenantId = 'c993f343-6514-4d35-a3b6-ae63c6bdab4e';
const foreignTenant = '01b69ed0-aa9f-45c5-9d4e-fff5d5c983f3';
const unknownId = '5e8edc6e-8761-4ca6-b5e0-72b6bb97dc2d';
const assurance: V7KeyAssurance = 'software-fixture';
const scope = <P extends V7HandlePurpose>(purpose: P): V7KeyScope<P> => ({ tenantId, purpose, floor: assurance });
const signers = ['owner-signing', 'agent-signing', 'executor-signing'] as const satisfies readonly V7SigningPurpose[];
const recipients = ['owner-review', 'agent-reply', 'executor-recipient'] as const satisfies readonly V7HpkePurpose[];
const purposes = [...signers, ...recipients];
const strongFloors = ['hardware-required', 'hardware-signer-with-wrapped-recipient'] as const satisfies readonly V7KeyFloor[];
const bytes = new TextEncoder().encode('test bytes');
const emptyOpen: V7HpkeOpen = { enc: '', wrappedKey: '', info: bytes, aad: bytes };
const failure = (error: V7KeyStoreFailure) => ({ ok: false, error });
const keyPairSchema = z.object({ publicKey: z.instanceof(CryptoKey), privateKey: z.instanceof(CryptoKey) });

const value = <T>(result: Result<T, V7KeyStoreFailure>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};

const createStore = (): V7KeyStore => createMemoryV7KeyStore();

afterEach(() => vi.restoreAllMocks());

describe('portable v7 fixture key store', () => {
  it('creates independent keys and returns only immutable public descriptors', async () => {
    const store = createStore();
    const generate = vi.spyOn(crypto.subtle, 'generateKey');
    expect(Reflect.ownKeys(store)).toEqual(['create', 'describe', 'sign', 'open']);
    const handles = new Set<string>();
    const publicKeys = new Set<string>();
    const kids = new Set<string>();
    for (const purpose of purposes) {
      const handle: V7KeyHandle<typeof purpose> = value(await store.create(scope(purpose)));
      expect(uuidSchema.safeParse(handle.id).success).toBe(true);
      expect(handle.id).not.toBe(handle.kid);
      expect(handle.purpose).toBe(purpose);
      expect(handle.assurance).toBe(assurance);
      expect(handle.spki).toMatch(/^[\w-]{122}$/u);
      expect(Buffer.from(handle.spki, 'base64url')).toHaveLength(91);
      expect(Object.isFrozen(handle)).toBe(true);
      expect(Reflect.ownKeys(handle)).toEqual(['id', 'purpose', 'spki', 'kid', 'assurance']);
      expect(JSON.parse(JSON.stringify(handle))).toEqual(handle);
      expect(value(await store.describe(handle.id, scope(purpose)))).toEqual(handle);
      handles.add(handle.id);
      publicKeys.add(handle.spki);
      kids.add(handle.kid);
    }
    expect([handles.size, publicKeys.size, kids.size]).toEqual([6, 6, 6]);
    for (const [index, call] of generate.mock.results.entries()) {
      const pair = keyPairSchema.parse(await call.value);
      const signing = index < signers.length;
      expect(generate).toHaveBeenNthCalledWith(index + 1, { name: signing ? 'ECDSA' : 'ECDH', namedCurve: 'P-256' }, false,
        signing ? ['sign'] : ['deriveBits']);
      expect(pair.privateKey.extractable).toBe(false);
      expect(pair.privateKey.usages).toEqual(signing ? ['sign'] : ['deriveBits']);
      expect(pair.publicKey.extractable).toBe(true);
      await expect(crypto.subtle.exportKey('pkcs8', pair.privateKey)).rejects.toMatchObject({ name: 'InvalidAccessError' });
      expect((await crypto.subtle.exportKey('spki', pair.publicKey)).byteLength).toBe(91);
    }
    const repeated = value(await store.create(scope('owner-signing')));
    expect(handles.has(repeated.id)).toBe(false);
    expect(publicKeys.has(repeated.spki)).toBe(false);
  });

  it('denies foreign tenants and all pairs of distinct purposes before private crypto', async () => {
    const store = createStore();
    const sign = vi.spyOn(crypto.subtle, 'sign');
    const derive = vi.spyOn(crypto.subtle, 'deriveBits');
    for (const purpose of purposes) {
      const { id } = value(await store.create(scope(purpose)));
      expect(await store.describe(id, { ...scope(purpose), tenantId: foreignTenant })).toEqual(failure('wrong_scope_or_purpose'));
      for (const other of purposes.filter((candidate) => candidate !== purpose)) {
        expect(await store.describe(id, scope(other))).toEqual(failure('wrong_scope_or_purpose'));
      }
      for (const other of signers.filter((candidate) => candidate !== purpose)) {
        expect(await store.sign(id, scope(other), bytes)).toEqual(failure('wrong_scope_or_purpose'));
      }
      for (const other of recipients.filter((candidate) => candidate !== purpose)) {
        expect(await store.open(id, scope(other), emptyOpen)).toEqual(failure('wrong_scope_or_purpose'));
      }
    }
    const signer = value(await store.create(scope('owner-signing')));
    const recipient = value(await store.create(scope('owner-review')));
    expect(await store.sign(signer.id, { ...scope('owner-signing'), tenantId: foreignTenant }, bytes)).toEqual(failure('wrong_scope_or_purpose'));
    expect(await store.open(recipient.id, { ...scope('owner-review'), tenantId: foreignTenant }, emptyOpen)).toEqual(failure('wrong_scope_or_purpose'));
    expect(await Reflect.apply(store.sign.bind(store), undefined, [recipient.id, scope('owner-review'), bytes])).toEqual(failure('wrong_scope_or_purpose'));
    expect(await Reflect.apply(store.open.bind(store), undefined, [signer.id, scope('owner-signing'), emptyOpen])).toEqual(failure('wrong_scope_or_purpose'));
    expect(sign).not.toHaveBeenCalled();
    expect(derive).not.toHaveBeenCalled();
  });

  it('never resolves an unknown, public-key-derived, or other instance’s handle', async () => {
    const original = createStore();
    const signing = scope('agent-signing');
    const hpke = scope('agent-reply');
    const signer = value(await original.create(signing));
    const recipient = value(await original.create(hpke));
    const generate = vi.spyOn(crypto.subtle, 'generateKey');
    const fresh = createStore();
    expect(await original.describe(unknownId, signing)).toEqual(failure('lost_handle'));
    expect(await original.describe(signer.kid, signing)).toEqual(failure('invalid_input'));
    expect(await fresh.describe(signer.id, signing)).toEqual(failure('lost_handle'));
    expect(await fresh.sign(signer.id, signing, bytes)).toEqual(failure('lost_handle'));
    expect(await fresh.open(recipient.id, hpke, emptyOpen)).toEqual(failure('lost_handle'));
    expect(value(await original.describe(signer.id, signing))).toEqual(signer);
    expect(generate).not.toHaveBeenCalled();
  });

  it.each(strongFloors)('never allocates or uses a fixture key at floor %s', async (floor) => {
    const store = createStore();
    const signing = scope('executor-signing');
    const hpke = scope('executor-recipient');
    const signer = value(await store.create(signing));
    const recipient = value(await store.create(hpke));
    const generate = vi.spyOn(crypto.subtle, 'generateKey');
    const sign = vi.spyOn(crypto.subtle, 'sign');
    const derive = vi.spyOn(crypto.subtle, 'deriveBits');
    const strongerSigner = { ...signing, floor };
    const strongerRecipient = { ...hpke, floor };
    expect(await store.create(strongerSigner)).toEqual(failure('assurance_floor'));
    expect(await store.create(strongerRecipient)).toEqual(failure('assurance_floor'));
    expect(await store.describe(signer.id, strongerSigner)).toEqual(failure('assurance_floor'));
    expect(await store.describe(recipient.id, strongerRecipient)).toEqual(failure('assurance_floor'));
    expect(await store.sign(signer.id, strongerSigner, bytes)).toEqual(failure('assurance_floor'));
    expect(await store.open(recipient.id, strongerRecipient, emptyOpen)).toEqual(failure('assurance_floor'));
    expect(generate).not.toHaveBeenCalled();
    expect(sign).not.toHaveBeenCalled();
    expect(derive).not.toHaveBeenCalled();
    expect(value(await store.describe(signer.id, signing))).toEqual(signer);
    expect(value(await store.describe(recipient.id, hpke))).toEqual(recipient);
    expect(value(await store.sign(signer.id, signing, bytes))).toHaveLength(64);
  });

  it('validates runtime inputs strictly, including the scope on lookup', async () => {
    const store = createStore();
    const signing = scope('owner-signing');
    const { id } = value(await store.create(signing));
    const generate = vi.spyOn(crypto.subtle, 'generateKey');
    const sign = vi.spyOn(crypto.subtle, 'sign');
    for (const bad of [null, { ...signing, tenantId: 'other' }, { ...signing, role: 'owner' }, { ...signing, floor: undefined },
      { ...signing, floor: 'hardware-backed' }, { ...signing, purpose: 'root-signing' }, { ...signing, purpose: 'recovery-recipient' }]) {
      expect(await Reflect.apply(store.create.bind(store), undefined, [bad])).toEqual(failure('invalid_input'));
      expect(await Reflect.apply(store.describe.bind(store), undefined, [id, bad])).toEqual(failure('invalid_input'));
    }
    expect(await store.describe('not-a-uuid', signing)).toEqual(failure('invalid_input'));
    expect(await Reflect.apply(store.sign.bind(store), undefined, [id, signing, [1, 2]])).toEqual(failure('invalid_input'));
    expect(generate).not.toHaveBeenCalled();
    expect(sign).not.toHaveBeenCalled();
  });

  it('denies a stored key whose algorithm disagrees with its purpose', async () => {
    const store = createStore();
    const signing = scope('agent-signing');
    const generate = vi.spyOn(crypto.subtle, 'generateKey');
    const signer = value(await store.create(signing));
    const pair = keyPairSchema.parse(await generate.mock.results[0]?.value);
    vi.spyOn(pair.privateKey, 'algorithm', 'get').mockReturnValue({ name: 'ECDH' });
    const sign = vi.spyOn(crypto.subtle, 'sign');
    expect(await store.describe(signer.id, signing)).toEqual(failure('wrong_scope_or_purpose'));
    expect(await store.sign(signer.id, signing, bytes)).toEqual(failure('wrong_scope_or_purpose'));
    expect(sign).not.toHaveBeenCalled();
  });

  it('normalizes backend refusals and never replaces an existing handle on collision', async () => {
    const store = createStore();
    const signing = scope('owner-signing');
    const ids = vi.spyOn(crypto, 'randomUUID').mockReturnValueOnce(unknownId);
    const signer = value(await store.create(signing));
    const cause = new Error('backend error details');
    const generate = vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValueOnce(cause);
    expect(await store.create(signing)).toEqual(failure('operation_refused'));
    expect(generate).toHaveBeenCalledOnce();
    ids.mockReturnValueOnce(unknownId);
    expect(await store.create(signing)).toEqual(failure('operation_refused'));
    expect(value(await store.describe(signer.id, signing))).toEqual(signer);
    vi.spyOn(crypto.subtle, 'sign').mockRejectedValueOnce(cause);
    expect(await store.sign(signer.id, signing, bytes)).toEqual(failure('operation_refused'));
  });
});
