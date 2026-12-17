import { z } from 'zod';

import { canonicalize } from '../domain/canonical-json.ts';
import { validation, type AppError } from '../domain/errors.ts';
import { uuidSchema } from '../domain/primitives.ts';
import { err, ok, type Result } from '../domain/result.ts';
import type { V7RecipientPurpose } from '../domain/v7-identity.ts';

const protocol = 'ztab/v7';
const kind = 'stored-version';
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const maxWireBytes = 64 * 1024;
export const maxV7StaticValueBytes = 32 * 1024;
export const v7HpkeSuite = Object.freeze({ kem: 0x0010, kdf: 0x0001, aead: 0x0002 });

const base64url = (minBytes: number, maxBytes = minBytes) => z.string()
  .min(Math.ceil(minBytes * 4 / 3))
  .max(Math.ceil(maxBytes * 4 / 3))
  .refine((value) => {
    if (/[^A-Za-z0-9_-]/u.test(value)) return false;
    const remainder = value.length % 4;
    if (remainder === 1) return false;
    if (remainder === 0) return true;
    const trailingBits = remainder === 2 ? 4 : 2;
    return alphabet.indexOf(value.slice(-1)) % (2 ** trailingBits) === 0;
  });

const kidSchema = base64url(32);
const positiveSafeInteger = z.int().positive();
const suiteSchema = z.strictObject({
  kem: z.literal(v7HpkeSuite.kem),
  kdf: z.literal(v7HpkeSuite.kdf),
  aead: z.literal(v7HpkeSuite.aead),
});

export const v7StaticHeaderSchema = z.strictObject({
  tenantId: uuidSchema,
  poolId: uuidSchema,
  secretId: uuidSchema,
  version: positiveSafeInteger,
  type: z.literal('static'),
  writeEpoch: positiveSafeInteger,
  suite: suiteSchema,
});

const recipientSchema = <Purpose extends V7RecipientPurpose>(purpose: Purpose) => z.strictObject({
  purpose: z.literal(purpose),
  kid: kidSchema,
  enc: base64url(65),
  wrappedKey: base64url(48),
});

export const v7StoredVersionSchema = z.strictObject({
  format: z.literal(7),
  kind: z.literal(kind),
  body: z.strictObject({
    header: v7StaticHeaderSchema,
    signerKid: kidSchema,
    nonce: base64url(12),
    sealedValue: base64url(17, maxV7StaticValueBytes + 16),
    recipients: z.tuple([recipientSchema('executor-recipient'), recipientSchema('recovery-recipient')]),
  }).refine(({ signerKid, recipients }) => new Set([signerKid, ...recipients.map(({ kid }) => kid)]).size === 3),
  signature: base64url(64),
});

export type V7StaticHeader = z.infer<typeof v7StaticHeaderSchema>;
export const v7TrialStaticHeader = (identity: Pick<V7StaticHeader, 'tenantId' | 'poolId' | 'secretId'>): V7StaticHeader => ({
  tenantId: identity.tenantId, poolId: identity.poolId, secretId: identity.secretId,
  version: 1, type: 'static', writeEpoch: 1, suite: v7HpkeSuite,
});
export type V7StoredVersion = z.infer<typeof v7StoredVersionSchema>;

const utf8 = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const v7HeaderBytes = (header: V7StaticHeader) => utf8.encode(canonicalize(header));
export const v7SigningBytes = (body: V7StoredVersion['body']) =>
  utf8.encode(canonicalize([protocol, kind, body.header.tenantId, body]));
export const v7RecipientInfo = (tenantId: string, kid: string) => utf8.encode(canonicalize([protocol, kind, tenantId, kid]));
export const encodeV7StoredVersion = (record: V7StoredVersion) => utf8.encode(canonicalize(record));

export const parseV7StoredVersion = (wire: Uint8Array): Result<V7StoredVersion, AppError> => {
  const invalid = () => err(validation('Invalid canonical v7 stored version'));
  if (wire.byteLength > maxWireBytes) return invalid();
  try {
    const text = decoder.decode(wire);
    const candidate: unknown = JSON.parse(text);
    const parsed = v7StoredVersionSchema.safeParse(candidate);
    if (!parsed.success || text !== canonicalize(parsed.data)) return invalid();
    return ok(parsed.data);
  } catch {
    return invalid();
  }
};
