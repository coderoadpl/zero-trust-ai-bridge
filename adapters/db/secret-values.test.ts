import { describe, expect, it } from 'vitest';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';

import { secretValueContext } from './encrypted-columns.js';
import { decryptSecretValue, encryptSecretValue } from './secret-values.js';

const encryptor = createAesGcmEncryptor(Buffer.alloc(32, 1).toString('base64'), 'values-test');
const otherKey = createAesGcmEncryptor(Buffer.alloc(32, 2).toString('base64'), 'values-test');
const first = { secretId: '00000000-0000-4000-8000-000000000001', version: 1 };
const second = { secretId: '00000000-0000-4000-8000-000000000002', version: 1 };
const token = { kind: 'token', value: 'tok-0123456789abcdef' } as const;
const basic = { kind: 'basic', username: 'robot', password: 'pw-0123456789abcdef' } as const;
const unreadable = { ok: false, error: { code: 'internal', message: 'Secret value could not be read' } };

describe('secret value envelope', () => {
  it('binds the secret id and version inside the encrypted plaintext', () => {
    const blob = encryptSecretValue(encryptor, first, token);

    expect(JSON.stringify(blob)).not.toContain(token.value);
    expect(encryptor.decryptJson(blob, secretValueContext(first.secretId, first.version))).toEqual({ v: 1, ...first, ...token });
    expect(decryptSecretValue(encryptor, first, blob)).toEqual({ ok: true, value: token });
    expect(decryptSecretValue(encryptor, second, encryptSecretValue(encryptor, second, basic))).toEqual({ ok: true, value: basic });
  });

  it('refuses a cipher read for another secret or version', () => {
    const blob = encryptSecretValue(encryptor, first, token);
    const forged = encryptor.encryptJson({ v: 1, ...first, ...token }, secretValueContext(second.secretId, second.version));

    expect(decryptSecretValue(encryptor, second, blob)).toEqual(unreadable);
    expect(decryptSecretValue(encryptor, { ...first, version: 2 }, blob)).toEqual(unreadable);
    expect(decryptSecretValue(encryptor, second, forged)).toEqual(unreadable);
    expect(() => encryptor.decryptJson(blob, secretValueContext(second.secretId, second.version))).toThrow();
  });

  it('refuses ciphers that do not decrypt to a bound value', () => {
    expect(decryptSecretValue(otherKey, first, encryptSecretValue(encryptor, first, token))).toEqual(unreadable);
    expect(decryptSecretValue(encryptor, first, encryptor.encryptJson('tok-0123456789abcdef', secretValueContext(first.secretId, first.version)))).toEqual(unreadable);
    expect(decryptSecretValue(encryptor, first, encryptor.encryptJson({ ...first, kind: 'token', value: 'x' }, secretValueContext(first.secretId, first.version)))).toEqual(unreadable);
  });
});
