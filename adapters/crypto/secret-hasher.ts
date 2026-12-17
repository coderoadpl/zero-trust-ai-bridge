import { randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto';

import { z } from 'zod';

import type { SecretHasherPort } from '#core/server/index.js';

const keyLength = 32;
const saltLength = 16;
const cost = 32_768;
const blockSize = 8;
const parallelization = 1;
const maxmem = 64 * 1024 * 1024;
const scryptOptions = { N: cost, r: blockSize, p: parallelization, maxmem };

const secretHashSchema = z
  .object({
    algorithm: z.literal('scrypt'),
    n: z.literal(String(cost)),
    r: z.literal(String(blockSize)),
    p: z.literal(String(parallelization)),
    salt: z.string().min(1),
    hash: z.string().min(1),
  })
  .strict();

const encode = (buffer: Buffer): string => buffer.toString('base64url');

const derive = (secret: string, salt: string): Buffer =>
  scryptSync(secret, Buffer.from(salt, 'base64url'), keyLength, scryptOptions);

const deriveAsync = async (secret: string, salt: string): Promise<Buffer> =>
  new Promise((resolve, reject) => {
    scrypt(secret, Buffer.from(salt, 'base64url'), keyLength, scryptOptions, (error, derivedKey) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve(derivedKey);
    });
  });

const parseHash = (secretHash: string) => {
  const [algorithm, n, r, p, salt, hash] = secretHash.split('$');
  return secretHashSchema.safeParse({ algorithm, n, r, p, salt, hash });
};

export const scryptSecretHasher: SecretHasherPort = {
  generateSecret: () => encode(randomBytes(32)),
  hashSecret: (secret) => {
    const salt = encode(randomBytes(saltLength));
    return ['scrypt', String(cost), String(blockSize), String(parallelization), salt, encode(derive(secret, salt))].join(
      '$',
    );
  },
  verifySecret: async (secret, secretHash) => {
    const parsed = parseHash(secretHash);
    if (!parsed.success) return false;
    const expected = Buffer.from(parsed.data.hash, 'base64url');
    const actual = await deriveAsync(secret, parsed.data.salt);
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  },
};
