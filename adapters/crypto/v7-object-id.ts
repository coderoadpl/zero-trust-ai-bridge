import { createHash } from 'node:crypto';

import { parseV7StoredVersion, v7SigningBytes, type V7StoredVersion } from '#core/contract/v7-record.ts';
import { ok } from '#core/domain/result.ts';

export const v7ObjectId = (body: V7StoredVersion['body']) =>
  createHash('sha256').update(v7SigningBytes(body)).digest('base64url');

export const v7WireObjectId = (wire: Uint8Array) => {
  const parsed = parseV7StoredVersion(wire);
  return parsed.ok ? ok(v7ObjectId(parsed.value.body)) : parsed;
};
