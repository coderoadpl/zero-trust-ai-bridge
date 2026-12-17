import { createCipheriv, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { EncryptedBlobSchema } from '#core/domain/index.js';

import { createAesGcmEncryptor, createRotatingAesGcmEncryptor, keyIdForMasterKey } from './encryptor.js';

const masterKey = randomBytes(32).toString('base64');

describe('createAesGcmEncryptor', () => {
  it('round-trips JSON through an encrypted envelope with a key id', () => {
    const encryptor = createAesGcmEncryptor(masterKey, 'test-key');
    const payload = { message: 'secret payload', count: 3, nested: ['alpha', true, null] };
    const encrypted = encryptor.encryptJson(payload);

    expect(EncryptedBlobSchema.safeParse(encrypted).success).toBe(true);
    expect(encrypted.kid).toBe('test-key');
    expect(encrypted.ct).not.toContain('secret payload');
    expect(encryptor.decryptJson(encrypted)).toEqual(payload);
  });

  it('uses a fresh 96-bit IV for every record', () => {
    const encryptor = createAesGcmEncryptor(masterKey);
    const first = encryptor.encryptJson({ value: 'same' });
    const second = encryptor.encryptJson({ value: 'same' });

    expect(first.kid).toBe(keyIdForMasterKey(masterKey));
    expect(Buffer.from(first.iv, 'base64')).toHaveLength(12);
    expect(first.iv).not.toBe(second.iv);
    expect(first.ct).not.toBe(second.ct);
  });

  it('refuses missing key material', () => {
    expect(() => createAesGcmEncryptor('')).toThrow('ZTAB_MASTER_KEY');
  });

  it.each([0, 1, 5, 16, 24, 31, 33, 64])('refuses a %i-byte decoded key', (bytes) => {
    expect(() => createAesGcmEncryptor(randomBytes(bytes).toString('base64'))).toThrow('ZTAB_MASTER_KEY');
  });

  it('accepts exactly 32 decoded bytes and round-trips through them', () => {
    const encryptor = createAesGcmEncryptor(randomBytes(32).toString('base64'));

    expect(encryptor.decryptJson(encryptor.encryptJson({ value: 'round-trip' }))).toEqual({ value: 'round-trip' });
  });

  it('accepts the previous key after rotation and refuses unknown key ids', () => {
    const oldKey = randomBytes(32).toString('base64');
    const newKey = randomBytes(32).toString('base64');
    const encryptor = createRotatingAesGcmEncryptor(oldKey, 'old');
    const oldCiphertext = encryptor.encryptJson({ value: 'old' });

    expect(encryptor.acceptMasterKey(newKey, 'new')).toBe('new');
    const newCiphertext = encryptor.encryptJson({ value: 'new' });

    expect(encryptor.decryptJson(oldCiphertext)).toEqual({ value: 'old' });
    expect(encryptor.decryptJson(newCiphertext)).toEqual({ value: 'new' });
    expect(() => encryptor.decryptJson({ ...oldCiphertext, kid: 'missing' })).toThrow('Unknown encrypted payload key id');
  });

  it('refuses decrypted payloads that are not finite JSON values', () => {
    const key = randomBytes(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update('1e999', 'utf8'), cipher.final()]);
    const encryptor = createAesGcmEncryptor(key.toString('base64'), 'raw');

    expect(() =>
      encryptor.decryptJson({
        v: 1,
        kid: 'raw',
        iv: iv.toString('base64'),
        ct: ct.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
      }),
    ).toThrow('Encrypted payload did not decode to JSON');
  });
});
