import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

import { canonicalize, type EncryptedBlob, EncryptedBlobSchema, type JsonValue } from '#core/domain/index.js';
import type { EncryptionContext, EncryptorPort } from '#core/server/index.js';

const algorithm = 'aes-256-gcm';
const ivBytes = 12;
const keyBytes = 32;
const contextBoundVersion = 2;

interface KeySlot {
  kid: string;
  key: Buffer;
}

export interface RotatingAesGcmEncryptor extends EncryptorPort {
  currentKid: () => string;
  acceptMasterKey: (masterKeyBase64: string, kid?: string) => string;
}

const isJsonValue = (value: unknown): value is JsonValue => {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJsonValue);
  if (typeof value !== 'object') return false;
  if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) return false;
  return Object.values(value).every(isJsonValue);
};

const decodeMasterKey = (masterKeyBase64: string): Buffer => {
  const key = Buffer.from(masterKeyBase64, 'base64');
  if (key.byteLength !== keyBytes) {
    throw new Error('ZTAB_MASTER_KEY must be a 32-byte base64 value');
  }
  return key;
};

const keyId = (key: Buffer): string => `sha256:${createHash('sha256').update(key).digest('hex').slice(0, 16)}`;

export const keyIdForMasterKey = (masterKeyBase64: string): string => keyId(decodeMasterKey(masterKeyBase64));

const associatedData = (kid: string, context: EncryptionContext): Buffer => {
  if (context.recordId.length === 0) throw new Error('Encryption context requires a record id');
  if (context.version !== undefined && (!Number.isSafeInteger(context.version) || context.version < 1)) {
    throw new Error('Encryption context version must be a positive integer');
  }
  return Buffer.from(
    canonicalize({
      format: 'ztab.encrypted-blob',
      v: contextBoundVersion,
      alg: algorithm,
      kid,
      purpose: context.purpose,
      recordId: context.recordId,
      version: context.version ?? null,
    }),
    'utf8',
  );
};

const seal = (slot: KeySlot, plaintext: JsonValue, context: EncryptionContext): EncryptedBlob => {
  const iv = randomBytes(ivBytes);
  const cipher = createCipheriv(algorithm, slot.key, iv);
  cipher.setAAD(associatedData(slot.kid, context));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(plaintext), 'utf8'), cipher.final()]);
  return EncryptedBlobSchema.parse({
    v: contextBoundVersion,
    kid: slot.kid,
    iv: iv.toString('base64'),
    ct: ciphertext.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  });
};

const open = (key: Buffer, envelope: EncryptedBlob, aad: Buffer | null): JsonValue => {
  const decipher = createDecipheriv(algorithm, key, Buffer.from(envelope.iv, 'base64'));
  if (aad !== null) decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const plaintext: unknown = JSON.parse(
    Buffer.concat([decipher.update(Buffer.from(envelope.ct, 'base64')), decipher.final()]).toString('utf8'),
  );
  if (!isJsonValue(plaintext)) throw new Error('Encrypted payload did not decode to JSON');
  return plaintext;
};

export const createRotatingAesGcmEncryptor = (masterKeyBase64: string, kid?: string): RotatingAesGcmEncryptor => {
  let current: KeySlot = { key: decodeMasterKey(masterKeyBase64), kid: kid ?? keyIdForMasterKey(masterKeyBase64) };
  const previous = new Map<string, Buffer>();
  const keyFor = (envelopeKid: string): Buffer => {
    if (envelopeKid === current.kid) return current.key;
    const key = previous.get(envelopeKid);
    if (key === undefined) throw new Error(`Unknown encrypted payload key id: ${envelopeKid}`);
    return key;
  };
  const openBound = (envelope: EncryptedBlob, context: EncryptionContext): JsonValue =>
    open(keyFor(envelope.kid), envelope, associatedData(envelope.kid, context));
  return {
    currentKid: () => current.kid,
    acceptMasterKey: (nextMasterKeyBase64, nextKid) => {
      const nextKey = decodeMasterKey(nextMasterKeyBase64);
      previous.set(current.kid, current.key);
      current = { key: nextKey, kid: nextKid ?? keyId(nextKey) };
      return current.kid;
    },
    encryptJson: (plaintext, context) => seal(current, plaintext, context),
    decryptJson: (ciphertext, context) => {
      const envelope = EncryptedBlobSchema.parse(ciphertext);
      if (envelope.v !== contextBoundVersion) {
        throw new Error('Legacy encrypted payload is not context-bound; run the migration entry with --upgrade-legacy-ciphertext');
      }
      return openBound(envelope, context);
    },
    upgradeLegacyBlob: (ciphertext, context) => {
      const envelope = EncryptedBlobSchema.parse(ciphertext);
      if (envelope.v === contextBoundVersion) {
        openBound(envelope, context);
        return envelope;
      }
      return seal(current, open(keyFor(envelope.kid), envelope, null), context);
    },
  };
};

export const createAesGcmEncryptor = (masterKeyBase64: string, kid?: string): EncryptorPort =>
  createRotatingAesGcmEncryptor(masterKeyBase64, kid);
