import { describe, expect, it } from 'vitest';

import { canonicalize } from '../domain/canonical-json.js';
import { encodeV7StoredVersion, parseV7StoredVersion, v7HeaderBytes, v7RecipientInfo, v7SigningBytes, type V7StoredVersion } from './v7-record.js';

const utf8 = (text: string) => new TextEncoder().encode(text);
const text = (input: Uint8Array) => new TextDecoder().decode(input);
const binary = (size: number, byte = 0) => Buffer.alloc(size, byte).toString('base64url');
const record: V7StoredVersion = {
  format: 7,
  kind: 'stored-version',
  body: {
    header: {
      tenantId: '00000000-0000-4000-8000-000000000001',
      poolId: '00000000-0000-4000-8000-000000000002',
      secretId: '00000000-0000-4000-8000-000000000003',
      version: 1,
      type: 'static',
      writeEpoch: 1,
      suite: { kem: 16, kdf: 1, aead: 2 },
    },
    signerKid: binary(32),
    nonce: binary(12),
    sealedValue: binary(17),
    recipients: [
      { purpose: 'executor-recipient', kid: binary(32, 1), enc: binary(65), wrappedKey: binary(48) },
      { purpose: 'recovery-recipient', kid: binary(32, 2), enc: binary(65), wrappedKey: binary(48) },
    ],
  },
  signature: binary(64),
};
const invalid = { ok: false, error: { code: 'validation', message: 'Invalid canonical v7 stored version' } };

const bodyText = '{"poolId":"00000000-0000-4000-8000-000000000002","secretId":"00000000-0000-4000-8000-000000000003","suite":{"aead":2,"kdf":1,"kem":16},"tenantId":"00000000-0000-4000-8000-000000000001","type":"static","version":1,"writeEpoch":1}';

describe('v7 canonical bytes', () => {
  it('pins the header, signing domain and HPKE recipient info', () => {
    const { body } = record;
    const { tenantId } = body.header;
    expect(text(v7HeaderBytes(body.header))).toBe(bodyText);
    expect(text(v7SigningBytes(body))).toBe(`["ztab/v7","stored-version","${tenantId}",${canonicalize(body)}]`);
    expect(text(v7RecipientInfo(tenantId, body.recipients[0].kid))).toBe(`["ztab/v7","stored-version","${tenantId}","${body.recipients[0].kid}"]`);
    expect(parseV7StoredVersion(encodeV7StoredVersion(record))).toEqual({ ok: true, value: record });
  });

  it('rejects duplicate fields, alternate JSON spellings, invalid UTF-8 and oversized input', () => {
    const wire = text(encodeV7StoredVersion(record));
    for (const variant of [
      wire.replace('"format":7', '"format":7,"format":7'),
      wire.replace('"version":1', '"version":1,"versio\\u006e":1'),
      wire.replace('"version":1', '"version":1.0'),
      wire.replace('"version":1', '"version":9007199254740992'),
      wire.replace('"version":1', '"version":1e0'),
      wire.replace('"type":"static"', '"type":"stati\\u0063"'),
      JSON.stringify(record),
      ` ${wire}`,
      String.fromCodePoint(0xfeff) + wire,
    ]) expect(parseV7StoredVersion(utf8(variant))).toEqual(invalid);
    expect(parseV7StoredVersion(Uint8Array.of(0xff))).toEqual(invalid);
    expect(parseV7StoredVersion(utf8(' '.repeat(64 * 1024 + 1)))).toEqual(invalid);
    expect(parseV7StoredVersion(utf8(''))).toEqual(invalid);
  });

  it('rejects unknown format, kind, suite and fields, swapped recipients and reused keys', () => {
    const wire = text(encodeV7StoredVersion(record));
    for (const variant of [
      wire.replace('"format":7', '"format":8'),
      wire.replace('"kind":"stored-version"', '"kind":"unrecognized"'),
      wire.replace('"aead":2', '"aead":1'),
      wire.replace('"kdf":1', '"kdf":2'),
      wire.replace('"kem":16', '"kem":17'),
      wire.replace('"kem":16', '"kem":16,"mode":1'),
      wire.replace('"writeEpoch":1', '"unrecognized":0,"writeEpoch":1'),
      wire.replace('"executor-recipient"', '"agent-signing"'),
      wire.replace(record.body.recipients[0].kid, record.body.signerKid),
      canonicalize({ ...record, body: { ...record.body, recipients: [...record.body.recipients].reverse() } }),
    ]) expect(parseV7StoredVersion(utf8(variant))).toEqual(invalid);
  });

  it('rejects base64url padding, nonzero trailing bits, nonalphabet bytes and impossible lengths', () => {
    const wire = text(encodeV7StoredVersion(record));
    const signature = record.signature;
    for (const badSignature of [`${signature}=`, `${signature.slice(0, -1)}B`, `${signature.slice(0, -1)}+`, signature.slice(1)]) {
      expect(parseV7StoredVersion(utf8(wire.replace(`"signature":"${signature}"`, `"signature":"${badSignature}"`)))).toEqual(invalid);
    }
    expect(parseV7StoredVersion(utf8(wire.replace(`"sealedValue":"${record.body.sealedValue}"`, `"sealedValue":"${binary(18)}A"`)))).toEqual(invalid);
  });
});
