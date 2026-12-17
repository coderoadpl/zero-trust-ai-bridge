import { lstat, mkdtemp, realpath, rm, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { v7HttpsOriginSchema, v7ObjectIdSchema, v7ObjectLimits } from '#core/contract/v7-relay.ts';
import { v7Base64url, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

import { importV7CiphertextBackup } from './ciphertext-backup.ts';

const archiveLimit = 6 * 1024 * 1024;
const digest = z.string().regex(/^[0-9a-f]{64}$/u);
const restoreInput = z.strictObject({
  context: z.strictObject({ origin: v7HttpsOriginSchema.max(512), tenantId: uuidSchema, signerKid: v7DigestSchema,
    sourceSha: z.string().regex(/^[0-9a-f]{40}$/u) }),
  archiveSignerSpki: v7Base64url(91), objectSignerSpki: v7Base64url(91), archiveSha256: digest,
  inventory: z.array(z.strictObject({ id: v7ObjectIdSchema, bytes: z.int().positive().max(v7ObjectLimits.objectBytes), sha256: digest }))
    .max(v7ObjectLimits.count),
  candidateParent: z.string().min(1),
});
const privateDirectory = async (directory: string) => {
  const info = await lstat(directory);
  if (!info.isDirectory() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0 || await realpath(directory) !== directory) {
    throw new Error('Invalid v7 off-node restore parent');
  }
};

export const restoreV7OffNodeArchive = async (archive: Uint8Array, input: unknown) => {
  if (archive.byteLength === 0 || archive.byteLength > archiveLimit) throw new Error('Invalid v7 off-node archive size');
  const { candidateParent, ...options } = restoreInput.parse(input);
  const bytes = Buffer.from(archive);
  await privateDirectory(candidateParent);
  const attemptDirectory = await mkdtemp(join(candidateParent, 'off-node-attempt-'));
  let confirmed = false;
  try {
    const archivePath = join(attemptDirectory, 'ciphertext.json');
    await writeFile(archivePath, bytes, { flag: 'wx', mode: 0o600 });
    const candidate = await importV7CiphertextBackup({ ...options, archivePath, candidateParent: attemptDirectory });
    await unlink(archivePath);
    confirmed = true;
    return { ...candidate, attemptDirectory, context: options.context };
  } finally {
    if (!confirmed) await rm(attemptDirectory, { recursive: true, force: true });
  }
};
