import type { z } from 'zod';

import { v7OpaqueApprovalSchema } from '#core/contract/v7-approval.ts';
import type { V7MailRecord } from '#core/contract/v7-mailbox.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import type { V7KeyPurpose } from '#core/domain/v7-identity.ts';

import { v7Digest, type v7PrivateKey, type v7PublicKey, v7Sign, v7Verify } from './v7-credentials.ts';
import { openV7DataKey, sealV7DataKey } from './v7-hpke.ts';
import { v7Refused } from './v7-enrollment.ts';

const info = (kind: V7MailRecord['kind'], tenant: string, kid: string) => v7CanonicalBytes([v7Protocol, 'mail', kind, tenant, kid]);
const aad = v7CanonicalBytes([v7Protocol, 'approval-box', 7]);
const receiptSize = 1024;
const receiptEncodingVersion = 1;
const extendedReceiptEncodingVersion = 2;
type ReceiptCapacity = typeof receiptSize | 2048;
const versionForCapacity = (capacity: ReceiptCapacity) => capacity === receiptSize ? receiptEncodingVersion : extendedReceiptEncodingVersion;

const packReceipt = (json: Uint8Array, capacity: ReceiptCapacity = receiptSize) => {
  try {
    if (json.byteLength >= capacity - 1) throw new Error('V7 receipt exceeds fixed capacity');
    const padded = new Uint8Array(capacity);
    padded[0] = versionForCapacity(capacity);
    padded.set(json, 1);
    return padded;
  } finally {
    json.fill(0);
  }
};

const unpackReceipt = (plain: Uint8Array, capacity: ReceiptCapacity = receiptSize) => {
  if (plain.byteLength !== capacity || plain[0] !== versionForCapacity(capacity)) return undefined;
  const end = plain.indexOf(0, 1);
  if (end < 2 || plain.subarray(end).some((byte) => byte !== 0)) return undefined;
  return plain.subarray(1, end);
};

export const sealV7Approval = async (kind: V7MailRecord['kind'], tenant: string, data: unknown,
  signer: NonNullable<ReturnType<typeof v7PrivateKey>>, recipient: NonNullable<ReturnType<typeof v7PublicKey>>,
  receiptCapacity: ReceiptCapacity = receiptSize): Promise<V7MailRecord> => {
  const json = v7CanonicalBytes(data);
  const plain = kind === 'receipt' ? packReceipt(json, receiptCapacity) : json;
  try {
    const box = await sealV7DataKey(recipient.publicKey, info(kind, tenant, recipient.kid), aad, plain);
    const wire = v7Sign(kind, tenant, box, signer);
    return { format: 7, id: v7Digest(kind, box), kind, payload: Buffer.from(v7CanonicalBytes(wire)).toString('base64url') };
  } finally {
    plain.fill(0);
  }
};

export const verifyV7ApprovalEnvelope = (record: V7MailRecord, kind: V7MailRecord['kind'], tenant: string,
  signer: { purpose: V7KeyPurpose; spki: string }) => {
  const wire = parseV7Wire(v7OpaqueApprovalSchema, Buffer.from(record.payload, 'base64url'));
  if (!wire.ok || record.kind !== kind || wire.value.kind !== kind || record.id !== v7Digest(kind, wire.value.body) ||
    !v7Verify(wire.value, tenant, signer.purpose, signer.spki)) return v7Refused();
  return wire;
};

export const openV7Approval = async <T>(record: V7MailRecord, kind: V7MailRecord['kind'], tenant: string, schema: z.ZodType<T>,
  signer: { purpose: V7KeyPurpose; spki: string }, recipient: NonNullable<ReturnType<typeof v7PrivateKey>>,
  receiptCapacity: ReceiptCapacity = receiptSize) => {
  const wire = verifyV7ApprovalEnvelope(record, kind, tenant, signer);
  if (!wire.ok) return wire;
  const plain = await openV7DataKey(recipient, info(kind, tenant, recipient.kid), aad, wire.value.body);
  if (!plain) return v7Refused();
  try {
    const json = kind === 'receipt' ? unpackReceipt(plain, receiptCapacity) : plain;
    return json ? parseV7Wire(schema, json) : v7Refused();
  } finally {
    plain.fill(0);
  }
};
