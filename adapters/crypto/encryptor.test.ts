import { createCipheriv, randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { EncryptedBlobSchema, type EncryptedBlob, type JsonValue } from '#core/domain/index.js';
import type { EncryptionContext } from '#core/server/index.js';

import { createAesGcmEncryptor, createRotatingAesGcmEncryptor, keyIdForMasterKey } from './encryptor.js';

const masterKey = randomBytes(32).toString('base64');
const rowA: EncryptionContext = { purpose: 'operation_record.input', recordId: '00000000-0000-4000-8000-00000000000a' };
const rowB: EncryptionContext = { purpose: 'operation_record.input', recordId: '00000000-0000-4000-8000-00000000000b' };
const secretV1: EncryptionContext = { purpose: 'secret_version.value', recordId: rowA.recordId, version: 1 };

const legacyBlob = (key: Buffer, kid: string, plaintext: JsonValue): EncryptedBlob => {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(plaintext), 'utf8'), cipher.final()]);
  return { v: 1, kid, iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
};

const flipFirstByte = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64');
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  return bytes.toString('base64');
};

describe('createAesGcmEncryptor', () => {
  it('round-trips JSON through a context-bound envelope with a key id', () => {
    const encryptor = createAesGcmEncryptor(masterKey, 'test-key');
    const payload = { message: 'secret payload', count: 3, nested: ['alpha', true, null] };
    const encrypted = encryptor.encryptJson(payload, rowA);

    expect(EncryptedBlobSchema.safeParse(encrypted).success).toBe(true);
    expect(encrypted.v).toBe(2);
    expect(encrypted.kid).toBe('test-key');
    expect(encrypted.ct).not.toContain('secret payload');
    expect(encryptor.decryptJson(encrypted, rowA)).toEqual(payload);
    expect(encryptor.decryptJson(encryptor.encryptJson('v', secretV1), secretV1)).toBe('v');
  });

  it('uses a fresh 96-bit IV for every record', () => {
    const encryptor = createAesGcmEncryptor(masterKey);
    const first = encryptor.encryptJson({ value: 'same' }, rowA);
    const second = encryptor.encryptJson({ value: 'same' }, rowA);

    expect(first.kid).toBe(keyIdForMasterKey(masterKey));
    expect(Buffer.from(first.iv, 'base64')).toHaveLength(12);
    expect(first.iv).not.toBe(second.iv);
    expect(first.ct).not.toBe(second.ct);
  });

  it('refuses a ciphertext swapped to another row, purpose or version', () => {
    const encryptor = createAesGcmEncryptor(masterKey);
    const sealed = encryptor.encryptJson({ value: 'row-a' }, rowA);
    const secret = encryptor.encryptJson({ value: 'secret' }, secretV1);

    expect(() => encryptor.decryptJson(sealed, rowB)).toThrow();
    expect(() => encryptor.decryptJson(sealed, { ...rowA, purpose: 'operation_record.result' })).toThrow();
    expect(() => encryptor.decryptJson(sealed, { ...rowA, purpose: 'audit_event.payload' })).toThrow();
    expect(() => encryptor.decryptJson(sealed, { ...rowA, version: 1 })).toThrow();
    expect(() => encryptor.decryptJson(secret, { ...secretV1, version: 2 })).toThrow();
    expect(() => encryptor.decryptJson(secret, { purpose: 'secret_version.value', recordId: rowA.recordId })).toThrow();
  });

  it('refuses a tampered tag, ciphertext, IV or key id', () => {
    const encryptor = createRotatingAesGcmEncryptor(masterKey, 'current');
    encryptor.acceptMasterKey(randomBytes(32).toString('base64'), 'next');
    const sealed = createAesGcmEncryptor(masterKey, 'current').encryptJson({ value: 'intact' }, rowA);

    expect(encryptor.decryptJson(sealed, rowA)).toEqual({ value: 'intact' });
    expect(() => encryptor.decryptJson({ ...sealed, tag: flipFirstByte(sealed.tag) }, rowA)).toThrow();
    expect(() => encryptor.decryptJson({ ...sealed, ct: flipFirstByte(sealed.ct) }, rowA)).toThrow();
    expect(() => encryptor.decryptJson({ ...sealed, iv: flipFirstByte(sealed.iv) }, rowA)).toThrow();
    expect(() => encryptor.decryptJson({ ...sealed, kid: 'next' }, rowA)).toThrow();
  });

  it('refuses an empty record id or a non-positive version', () => {
    const encryptor = createAesGcmEncryptor(masterKey);

    expect(() => encryptor.encryptJson('x', { ...rowA, recordId: '' })).toThrow('record id');
    expect(() => encryptor.encryptJson('x', { ...secretV1, version: 0 })).toThrow('positive integer');
    expect(() => encryptor.encryptJson('x', { ...secretV1, version: 1.5 })).toThrow('positive integer');
  });

  it('never decrypts a legacy unbound envelope at runtime', () => {
    const key = randomBytes(32);
    const encryptor = createAesGcmEncryptor(key.toString('base64'), 'legacy');

    expect(() => encryptor.decryptJson(legacyBlob(key, 'legacy', { value: 'old' }), rowA)).toThrow('--upgrade-legacy-ciphertext');
  });

  it('upgrades a legacy envelope into one bound to its row and the current key', () => {
    const oldKey = randomBytes(32);
    const encryptor = createRotatingAesGcmEncryptor(oldKey.toString('base64'), 'old');
    encryptor.acceptMasterKey(randomBytes(32).toString('base64'), 'new');
    const upgraded = encryptor.upgradeLegacyBlob(legacyBlob(oldKey, 'old', { value: 'old' }), rowA);

    expect(upgraded).toMatchObject({ v: 2, kid: 'new' });
    expect(encryptor.decryptJson(upgraded, rowA)).toEqual({ value: 'old' });
    expect(() => encryptor.decryptJson(upgraded, rowB)).toThrow();
  });

  it('returns a bound envelope unchanged on upgrade only when its context matches', () => {
    const encryptor = createAesGcmEncryptor(masterKey);
    const sealed = encryptor.encryptJson({ value: 'bound' }, rowA);

    expect(encryptor.upgradeLegacyBlob(sealed, rowA)).toEqual(sealed);
    expect(() => encryptor.upgradeLegacyBlob(sealed, rowB)).toThrow();
  });

  it('refuses to upgrade a tampered legacy envelope', () => {
    const key = randomBytes(32);
    const encryptor = createAesGcmEncryptor(key.toString('base64'), 'legacy');
    const legacy = legacyBlob(key, 'legacy', { value: 'old' });

    expect(() => encryptor.upgradeLegacyBlob({ ...legacy, tag: flipFirstByte(legacy.tag) }, rowA)).toThrow();
  });

  it('refuses missing key material', () => {
    expect(() => createAesGcmEncryptor('')).toThrow('ZTAB_MASTER_KEY');
  });

  it.each([0, 1, 5, 16, 24, 31, 33, 64])('refuses a %i-byte decoded key', (bytes) => {
    expect(() => createAesGcmEncryptor(randomBytes(bytes).toString('base64'))).toThrow('ZTAB_MASTER_KEY');
  });

  it('accepts the previous key after rotation and refuses unknown key ids', () => {
    const oldKey = randomBytes(32).toString('base64');
    const newKey = randomBytes(32).toString('base64');
    const encryptor = createRotatingAesGcmEncryptor(oldKey, 'old');
    const oldCiphertext = encryptor.encryptJson({ value: 'old' }, rowA);

    expect(encryptor.acceptMasterKey(newKey, 'new')).toBe('new');
    const newCiphertext = encryptor.encryptJson({ value: 'new' }, rowA);

    expect(encryptor.decryptJson(oldCiphertext, rowA)).toEqual({ value: 'old' });
    expect(encryptor.decryptJson(newCiphertext, rowA)).toEqual({ value: 'new' });
    expect(() => encryptor.decryptJson({ ...oldCiphertext, kid: 'missing' }, rowA)).toThrow('Unknown encrypted payload key id');
  });

  it('refuses legacy payloads that are not finite JSON values', () => {
    const key = randomBytes(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update('1e999', 'utf8'), cipher.final()]);
    const encryptor = createAesGcmEncryptor(key.toString('base64'), 'raw');

    expect(() =>
      encryptor.upgradeLegacyBlob(
        { v: 1, kid: 'raw', iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') },
        rowA,
      ),
    ).toThrow('Encrypted payload did not decode to JSON');
  });
});
