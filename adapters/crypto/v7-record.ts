import { randomBytes, sign, verify, webcrypto } from 'node:crypto';

import {
  encodeV7StoredVersion, maxV7StaticValueBytes, parseV7StoredVersion, v7HeaderBytes, v7RecipientInfo,
  v7SigningBytes, v7StaticHeaderSchema, type V7StaticHeader, type V7StoredVersion,
} from '#core/contract/v7-record.ts';
import { conflict, forbidden, unauthorized, validation, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import type { V7RecipientPurpose } from '#core/domain/v7-identity.ts';

import { openV7DataKey, sealV7DataKey } from './v7-hpke.ts';
import { boundV7Key, type V7Key } from './v7-keys.ts';
import { v7ObjectId } from './v7-object-id.ts';

export const v7StaticConflict = () => err(conflict('Local v7 static object is already pinned'));

const storedVersionSignature = { dsaEncoding: 'ieee-p1363' } as const;
const aesGcm = (iv: Uint8Array<ArrayBuffer>, additionalData: Uint8Array<ArrayBuffer>) =>
  ({ name: 'AES-GCM', iv, additionalData, tagLength: 128 });

interface SealKeys {
  author: V7Key;
  executor: V7Key;
  recovery: V7Key;
}

export const sealV7StoredVersion = async (
  inputHeader: V7StaticHeader,
  plaintext: Uint8Array,
  keys: SealKeys,
): Promise<Result<Uint8Array, AppError>> => {
  const parsed = v7StaticHeaderSchema.safeParse(inputHeader);
  if (!parsed.success || plaintext.byteLength === 0 || plaintext.byteLength > maxV7StaticValueBytes) {
    return err(validation('Invalid v7 static value or header'));
  }
  const header = parsed.data;
  const { tenantId } = header;
  const author = boundV7Key(keys.author, tenantId, 'owner-signing', 'private');
  const executor = boundV7Key(keys.executor, tenantId, 'executor-recipient', 'public');
  const recovery = boundV7Key(keys.recovery, tenantId, 'recovery-recipient', 'public');
  if (!author || !executor || !recovery || new Set([author.kid, executor.kid, recovery.kid]).size !== 3) {
    return err(forbidden('The v7 write requires separate authorized tenant keys'));
  }

  const dataKeyBuffer = new ArrayBuffer(32);
  const rawDataKey = new Uint8Array(dataKeyBuffer);
  const nonce = randomBytes(12);
  const value = new Uint8Array(plaintext);
  try {
    webcrypto.getRandomValues(rawDataKey);
    const aad = v7HeaderBytes(header);
    const dataKey = await webcrypto.subtle.importKey('raw', dataKeyBuffer, 'AES-GCM', false, ['encrypt']);
    const sealed = await webcrypto.subtle.encrypt(aesGcm(nonce, aad), dataKey, value);
    const wrap = async <Purpose extends V7RecipientPurpose>(purpose: Purpose, recipient: typeof executor) => ({
      purpose,
      kid: recipient.kid,
      ...await sealV7DataKey(recipient.publicKey, v7RecipientInfo(tenantId, recipient.kid), aad, dataKeyBuffer),
    });
    const body: V7StoredVersion['body'] = {
      header,
      signerKid: author.kid,
      nonce: nonce.toString('base64url'),
      sealedValue: Buffer.from(sealed).toString('base64url'),
      recipients: [await wrap('executor-recipient', executor), await wrap('recovery-recipient', recovery)],
    };
    const signature = sign('sha256', v7SigningBytes(body), { key: author.key, ...storedVersionSignature }).toString('base64url');
    return ok(encodeV7StoredVersion({ format: 7, kind: 'stored-version', body, signature }));
  } finally {
    rawDataKey.fill(0);
    value.fill(0);
  }
};

interface OpenKeys {
  expectedHeader: V7StaticHeader;
  author: V7Key;
  recipient: V7Key;
}

const authenticateV7StoredVersion = (wire: Uint8Array, keys: OpenKeys, kind: 'public' | 'private') => {
  const expectedHeader = v7StaticHeaderSchema.safeParse(keys.expectedHeader);
  if (!expectedHeader.success) return err(validation('Invalid expected v7 static header'));
  const parsed = parseV7StoredVersion(wire);
  if (!parsed.ok) return parsed;
  const { body, signature } = parsed.value;
  const { tenantId } = body.header;
  if (tenantId !== expectedHeader.data.tenantId) return err(forbidden('The v7 record is not in the expected tenant'));
  const author = boundV7Key(keys.author, tenantId, 'owner-signing', 'public');
  if (!author || author.kid !== body.signerKid ||
    !verify('sha256', v7SigningBytes(body), { key: author.key, ...storedVersionSignature }, Buffer.from(signature, 'base64url'))) {
    return err(unauthorized('Invalid v7 record signature'));
  }

  const aad = v7HeaderBytes(body.header);
  if (!Buffer.from(aad).equals(v7HeaderBytes(expectedHeader.data))) {
    return err(forbidden('The v7 record does not match the expected header'));
  }

  const wrapped = body.recipients.find(({ purpose }) => purpose === keys.recipient.purpose);
  const recipient = wrapped && boundV7Key(keys.recipient, tenantId, wrapped.purpose, kind);
  if (!wrapped || !recipient || wrapped.kid !== recipient.kid) return err(forbidden('The v7 record is not addressed to this key'));

  return ok({ body, recipient, wrapped, aad });
};

export const authorizeV7StoredVersion = (wire: Uint8Array, keys: OpenKeys) => authenticateV7StoredVersion(wire, keys, 'private');

export const verifyV7StoredVersion = (wire: Uint8Array, keys: OpenKeys) => authenticateV7StoredVersion(wire, keys, 'public');

type AuthorizedVersion = Extract<ReturnType<typeof authorizeV7StoredVersion>, { ok: true }>['value'];

export const openV7StoredVersion = async (wire: Uint8Array, keys: OpenKeys): Promise<Result<Uint8Array, AppError>> => {
  const authorized = authorizeV7StoredVersion(wire, keys);
  return authorized.ok ? openAuthorizedVersion(authorized.value) : authorized;
};

export const openV7StaticObject = async (wire: Uint8Array, keys: OpenKeys, object: string): Promise<Result<Uint8Array, AppError>> => {
  const authorized = authorizeV7StoredVersion(wire, keys);
  if (!authorized.ok) return authorized;
  if (v7ObjectId(authorized.value.body) !== object) return err(forbidden('The v7 record is not the approved static object'));
  return openAuthorizedVersion(authorized.value);
};

const openAuthorizedVersion = async ({ body, recipient, wrapped, aad }: AuthorizedVersion): Promise<Result<Uint8Array, AppError>> => {
  const { tenantId } = body.header;
  const invalidTag = () => err(unauthorized('Invalid v7 record authentication tag'));
  const rawDataKey = await openV7DataKey(recipient, v7RecipientInfo(tenantId, wrapped.kid), aad, wrapped);
  if (!rawDataKey) return invalidTag();
  try {
    const dataKey = await webcrypto.subtle.importKey('raw', rawDataKey, 'AES-GCM', false, ['decrypt']);
    const output = await webcrypto.subtle.decrypt(
      aesGcm(Buffer.from(body.nonce, 'base64url'), aad), dataKey, Buffer.from(body.sealedValue, 'base64url'),
    );
    return ok(new Uint8Array(output));
  } catch (error) {
    if (error instanceof DOMException && error.name === 'OperationError') return invalidTag();
    throw error;
  } finally {
    rawDataKey.fill(0);
  }
};
