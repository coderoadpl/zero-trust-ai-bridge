import { describe, expect, it } from 'vitest';

import { scryptSecretHasher } from './secret-hasher.js';

describe('scryptSecretHasher', () => {
  it('generates 43-character base64url secrets and verifies only the matching secret', async () => {
    const secret = scryptSecretHasher.generateSecret();
    const hash = scryptSecretHasher.hashSecret(secret);

    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(hash).toContain('scrypt$32768$8$1$');
    await expect(scryptSecretHasher.verifySecret(secret, hash)).resolves.toBe(true);
    await expect(scryptSecretHasher.verifySecret(`${secret.slice(0, -1)}x`, hash)).resolves.toBe(false);
    await expect(scryptSecretHasher.verifySecret(secret, 'not-a-hash')).resolves.toBe(false);
  });

  it('uses a new salt for each stored hash', () => {
    const secret = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

    expect(scryptSecretHasher.hashSecret(secret)).not.toBe(scryptSecretHasher.hashSecret(secret));
  });
});
