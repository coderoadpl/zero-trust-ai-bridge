import { createHash, createPublicKey, verify } from 'node:crypto';

import { describe, expect, it, vi } from 'vitest';

import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import type { Result } from '#core/domain/result.ts';

import { v7PublicKey, v7Verify } from '../v7-credentials.ts';
import { checkV7HpkeVector, sealV7DataKey } from '../v7-hpke.ts';
import { createMemoryV7KeyStore } from './memory.ts';
import type { V7HandlePurpose, V7HpkeOpen, V7KeyScope, V7KeyStore, V7KeyStoreFailure } from './port.ts';

const tenantId = 'c993f343-6514-4d35-a3b6-ae63c6bdab4e';
const scope = <P extends V7HandlePurpose>(purpose: P): V7KeyScope<P> => ({ tenantId, purpose, floor: 'software-fixture' });
const value = <T>(result: Result<T, V7KeyStoreFailure>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};

const tamper = (input: Uint8Array) => {
  const changed = Buffer.from(input);
  changed.writeUInt8(changed.readUInt8(0) ^ 1, 0);
  return changed;
};

const spki = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3-257rn0s2ldbqkLJK2KRiMohYjlrQ';
const compressedSpki = 'MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU';
const importPublicSpki = (encoded: string) => createPublicKey({ key: Buffer.from(encoded, 'base64url'), type: 'spki', format: 'der' });
const encoder = new TextEncoder();
const info = encoder.encode('v7 data key');
const aad = encoder.encode('v7 authenticated header');
const plaintext = Uint8Array.from({ length: 32 }, (_, index) => index);
const refusal = { ok: false, error: 'operation_refused' };
const invalid = { ok: false, error: 'invalid_input' };

describe('v7 custody compatibility vectors', () => {
  it('verifies RFC 7515 Appendix A.3 over the exact JWS signing input and rejects a tampered signature', () => {
    const protectedHeader = 'eyJhbGciOiJFUzI1NiJ9';
    const payload = 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
    const signingInput = Buffer.from(`${protectedHeader}.${payload}`, 'ascii');
    const signature = Buffer.from('DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q', 'base64url');
    const bound = v7PublicKey(tenantId, 'owner-signing', spki);
    expect(bound).toBeDefined();
    if (bound === undefined) throw new Error('RFC public key rejected');
    const options = { key: bound.publicKey, dsaEncoding: 'ieee-p1363' } as const;
    expect(signature).toHaveLength(64);
    expect(verify('sha256', signingInput, options, signature)).toBe(true);
    expect(verify('sha256', signingInput, options, tamper(signature))).toBe(false);
    expect(verify('sha256', signingInput, { ...options, key: importPublicSpki(compressedSpki) }, signature)).toBe(true);
  });

  it('rejects compressed, altered, padded, and differently encoded SPKI representations', () => {
    const der = Buffer.from(spki, 'base64url');
    const altered = tamper(der).toString('base64url');
    const extended = Buffer.concat([der, Buffer.of(0)]).toString('base64url');
    for (const encoded of [compressedSpki, altered, extended, `${spki}==`, `${spki.slice(0, -1)}R`]) {
      expect(v7PublicKey(tenantId, 'owner-signing', encoded)).toBeUndefined();
    }
  });

  it.each(['owner-signing', 'agent-signing', 'executor-signing'] as const)('produces v7-compatible P1363 signatures for %s', async (purpose) => {
    const store: V7KeyStore = createMemoryV7KeyStore();
    const signing = scope(purpose);
    const handle = value(await store.create(signing));
    const kind = 'intent';
    const body = { purpose: 'compatibility', count: 2 };
    const input = v7CanonicalBytes([v7Protocol, kind, tenantId, body]);
    const signature = value(await store.sign(handle.id, signing, input));
    expect(signature).toHaveLength(64);
    const record = { format: 7, kind, body, signature: Buffer.from(signature).toString('base64url') } as const;
    expect(v7Verify(record, tenantId, purpose, handle.spki)).toBe(true);
    expect(v7Verify({ ...record, signature: tamper(signature).toString('base64url') }, tenantId, purpose, handle.spki)).toBe(false);
    expect(v7PublicKey(tenantId, purpose, handle.spki)?.kid).toBe(handle.kid);
    expect(createHash('sha256').update(Buffer.from(handle.spki, 'base64url')).digest('base64url')).toBe(handle.kid);
  });

  it('matches the CFRG RFC 9180 base vector for suite 16/1/2', async () => {
    await expect(checkV7HpkeVector()).resolves.toBe(true);
  });

  it.each(['owner-review', 'agent-reply', 'executor-recipient'] as const)('opens a v7 HPKE data key for %s with no private export', async (purpose) => {
    const store: V7KeyStore = createMemoryV7KeyStore();
    const recipient = scope(purpose);
    const handle = value(await store.create(recipient));
    const bound = v7PublicKey(tenantId, purpose, handle.spki);
    expect(bound?.kid).toBe(handle.kid);
    if (bound === undefined) throw new Error('recipient public key rejected');
    const wrapped = await sealV7DataKey(bound.publicKey, info, aad, plaintext);
    const exportKey = vi.spyOn(crypto.subtle, 'exportKey');
    try {
      expect(value(await store.open(handle.id, recipient, { ...wrapped, info, aad }))).toEqual(plaintext);
      for (const [format, key] of exportKey.mock.calls) {
        expect(format).not.toBe('pkcs8');
        expect(key.type).not.toBe('private');
      }
    } finally {
      exportKey.mockRestore();
    }
  });

  it('authenticates the context, ciphertext, encapsulation, and exact recipient', async () => {
    const store: V7KeyStore = createMemoryV7KeyStore();
    const recipient = scope('executor-recipient');
    const handle = value(await store.create(recipient));
    const other = value(await store.create(recipient));
    const key = importPublicSpki(handle.spki);
    const wrapped = await sealV7DataKey(key, info, aad, plaintext);
    const otherEnc = (await sealV7DataKey(key, info, aad, plaintext)).enc;
    const input: V7HpkeOpen = { ...wrapped, info, aad };
    const invalidPoint = Buffer.alloc(65);
    invalidPoint[0] = 4;
    for (const changed of [
      { ...input, info: tamper(info) },
      { ...input, aad: tamper(aad) },
      { ...input, wrappedKey: tamper(Buffer.from(wrapped.wrappedKey, 'base64url')).toString('base64url') },
      { ...input, enc: otherEnc },
      { ...input, enc: invalidPoint.toString('base64url') },
    ]) {
      expect(await store.open(handle.id, recipient, changed)).toEqual(refusal);
    }
    expect(await store.open(other.id, recipient, input)).toEqual(refusal);
    expect(value(await store.open(handle.id, recipient, input))).toEqual(plaintext);
  });

  it('enforces canonical encodings, exact shapes, and HPKE size boundaries', async () => {
    const store: V7KeyStore = createMemoryV7KeyStore();
    const recipient = scope('owner-review');
    const handle = value(await store.create(recipient));
    const key = importPublicSpki(handle.spki);
    const wrapped = await sealV7DataKey(key, info, aad, plaintext);
    const input: V7HpkeOpen = { ...wrapped, info, aad };
    const maximum = 32 * 1024;
    const malformedPoint = Buffer.from(wrapped.enc, 'base64url');
    malformedPoint[0] = 2;
    const invalidEncodings = [
      { ...input, enc: Buffer.alloc(64, 4).toString('base64url') },
      { ...input, enc: Buffer.alloc(66, 4).toString('base64url') },
      { ...input, enc: `${wrapped.enc}=` },
      { ...input, enc: malformedPoint.toString('base64url') },
      { ...input, wrappedKey: `${wrapped.wrappedKey}=` },
      { ...input, wrappedKey: Buffer.alloc(16).toString('base64url') },
      { ...input, wrappedKey: Buffer.alloc(maximum + 17).toString('base64url') },
      { ...input, info: new Uint8Array(maximum + 1) },
      { ...input, aad: new Uint8Array(maximum + 1) },
      { ...input, info: [] },
      { ...input, privateKey: 'not an input' },
    ];
    for (const changed of invalidEncodings) {
      expect(await Reflect.apply(store.open.bind(store), undefined, [handle.id, recipient, changed])).toEqual(invalid);
    }
    for (const length of [1, maximum]) {
      const context = new Uint8Array(length === 1 ? 0 : maximum).fill(7);
      const clear = new Uint8Array(length).fill(11);
      const sealed = await sealV7DataKey(key, context, context, clear);
      expect(value(await store.open(handle.id, recipient, { ...sealed, info: context, aad: context }))).toEqual(clear);
    }
  });
});
