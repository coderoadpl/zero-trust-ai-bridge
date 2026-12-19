import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';

import { z } from 'zod';

import { canonicalize } from '#core/domain/index.js';

export class Prod1Failure extends Error {}

export const envelopeFormat = 'ztab-off-node-backup/1';

const keyBytes = 32;
const ivBytes = 12;
const tagBytes = 16;
const snapshotIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const fileNamePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;

export interface BackupFile {
  name: string;
  data: Buffer;
}

const headerSchema = z.strictObject({
  format: z.literal(envelopeFormat),
  snapshotId: z.string().regex(snapshotIdPattern),
  keyId: z.string().regex(/^[0-9a-f]{32}$/u),
  iv: z.base64(),
});

const envelopeSchema = headerSchema.extend({
  tag: z.base64(),
  ciphertext: z.base64(),
});

const payloadSchema = z.strictObject({
  snapshotId: z.string().regex(snapshotIdPattern),
  files: z
    .array(z.strictObject({ name: z.string().regex(fileNamePattern), sha256: z.string().regex(/^[0-9a-f]{64}$/u), data: z.base64() }))
    .min(1),
});

type EnvelopeHeader = z.output<typeof headerSchema>;

export const sha256Hex = (input: Buffer | string): string => createHash('sha256').update(input).digest('hex');

export const parseEnvelopeKey = (text: string): Buffer => {
  const trimmed = text.trim();
  const parsed = z.base64().safeParse(trimmed);
  const key = parsed.success ? Buffer.from(trimmed, 'base64') : Buffer.alloc(0);
  if (key.length !== keyBytes) throw new Prod1Failure('Envelope key must be 32 bytes of base64');
  return key;
};

const derive = (key: Buffer, purpose: string): Buffer =>
  Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), `${envelopeFormat}/${purpose}`, keyBytes));

export const envelopeKeyId = (key: Buffer): string => sha256Hex(derive(key, 'key-id')).slice(0, 32);

const additionalData = (header: EnvelopeHeader): Buffer => Buffer.from(canonicalize(header), 'utf8');

export const sealBackup = (snapshotId: string, files: readonly BackupFile[], key: Buffer, iv: Buffer = randomBytes(ivBytes)): Buffer => {
  if (!snapshotIdPattern.test(snapshotId)) throw new Prod1Failure('Snapshot id is not a safe name');
  const names = files.map((file) => file.name);
  if (files.length === 0 || new Set(names).size !== names.length || !names.every((name) => fileNamePattern.test(name))) {
    throw new Prod1Failure('Backup files must have unique safe names');
  }
  const header = headerSchema.parse({ format: envelopeFormat, snapshotId, keyId: envelopeKeyId(key), iv: iv.toString('base64') });
  const payload = canonicalize({
    snapshotId,
    files: [...files]
      .sort((left, right) => left.name.localeCompare(right.name))
      .map((file) => ({ name: file.name, sha256: sha256Hex(file.data), data: file.data.toString('base64') })),
  });
  const cipher = createCipheriv('aes-256-gcm', derive(key, 'aead'), iv, { authTagLength: tagBytes });
  cipher.setAAD(additionalData(header));
  const ciphertext = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  return Buffer.from(
    `${JSON.stringify({ ...header, tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') })}\n`,
    'utf8',
  );
};

const parseJson = (bytes: Buffer): unknown => {
  try {
    const decoded: unknown = JSON.parse(bytes.toString('utf8'));
    return decoded;
  } catch {
    throw new Prod1Failure('Envelope is not valid JSON');
  }
};

export const openBackup = (bytes: Buffer, key: Buffer): { snapshotId: string; files: BackupFile[] } => {
  const envelope = envelopeSchema.safeParse(parseJson(bytes));
  if (!envelope.success) throw new Prod1Failure('Envelope does not match the expected format');
  const { tag, ciphertext, ...header } = envelope.data;
  if (header.keyId !== envelopeKeyId(key)) throw new Prod1Failure('Envelope was sealed under a different key');
  const iv = Buffer.from(header.iv, 'base64');
  const authTag = Buffer.from(tag, 'base64');
  if (iv.length !== ivBytes || authTag.length !== tagBytes) throw new Prod1Failure('Envelope nonce or tag has the wrong size');
  let plaintext: Buffer;
  try {
    const decipher = createDecipheriv('aes-256-gcm', derive(key, 'aead'), iv, { authTagLength: tagBytes });
    decipher.setAAD(additionalData(header));
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64')), decipher.final()]);
  } catch {
    throw new Prod1Failure('Envelope authentication failed');
  }
  const payload = payloadSchema.safeParse(parseJson(plaintext));
  if (!payload.success || payload.data.snapshotId !== header.snapshotId) throw new Prod1Failure('Envelope payload is malformed');
  const files = payload.data.files.map((file) => {
    const data = Buffer.from(file.data, 'base64');
    if (sha256Hex(data) !== file.sha256) throw new Prod1Failure(`Envelope file ${file.name} does not match its digest`);
    return { name: file.name, data };
  });
  if (new Set(files.map((file) => file.name)).size !== files.length) throw new Prod1Failure('Envelope repeats a file name');
  return { snapshotId: header.snapshotId, files };
};
