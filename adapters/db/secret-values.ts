import { z } from 'zod';

import { err, internal, ok, uuidSchema, type AppError, type EncryptedBlob, type Result, type SecretValue } from '#core/domain/index.js';
import type { EncryptorPort } from '#core/server/index.js';

import { secretValueContext } from './encrypted-columns.js';

interface SecretVersionRef {
  secretId: string;
  version: number;
}

const bindingShape = { v: z.literal(1), secretId: uuidSchema, version: z.number().int().positive() };

const secretValuePlaintextSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...bindingShape, kind: z.literal('token'), value: z.string() }),
  z.strictObject({ ...bindingShape, kind: z.literal('basic'), username: z.string(), password: z.string() }),
]);

export const encryptSecretValue = (encryptor: EncryptorPort, ref: SecretVersionRef, value: SecretValue): EncryptedBlob =>
  encryptor.encryptJson(
    value.kind === 'token'
      ? { v: 1, secretId: ref.secretId, version: ref.version, kind: 'token', value: value.value }
      : { v: 1, secretId: ref.secretId, version: ref.version, kind: 'basic', username: value.username, password: value.password },
    secretValueContext(ref.secretId, ref.version),
  );

const unreadable = (): AppError => internal('Secret value could not be read');

const plaintextOf = (
  encryptor: EncryptorPort,
  ref: SecretVersionRef,
  blob: EncryptedBlob,
): z.infer<typeof secretValuePlaintextSchema> | null => {
  try {
    const parsed = secretValuePlaintextSchema.safeParse(encryptor.decryptJson(blob, secretValueContext(ref.secretId, ref.version)));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
};

export const decryptSecretValue = (
  encryptor: EncryptorPort,
  ref: SecretVersionRef,
  blob: EncryptedBlob,
): Result<SecretValue, AppError> => {
  const plaintext = plaintextOf(encryptor, ref, blob);
  if (plaintext === null) return err(unreadable());
  if (plaintext.secretId !== ref.secretId || plaintext.version !== ref.version) return err(unreadable());
  return ok(
    plaintext.kind === 'token'
      ? { kind: 'token', value: plaintext.value }
      : { kind: 'basic', username: plaintext.username, password: plaintext.password },
  );
};
