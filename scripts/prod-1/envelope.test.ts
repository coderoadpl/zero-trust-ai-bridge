import { describe, expect, it } from 'vitest';

import { envelopeFormat, envelopeKeyId, openBackup, parseEnvelopeKey, Prod1Failure, sealBackup } from './envelope.js';

const key = Buffer.alloc(32, 3);
const otherKey = Buffer.alloc(32, 4);
const files = [
  { name: 'pgdata.tar.gz', data: Buffer.from('archive bytes') },
  { name: 'manifest.json', data: Buffer.from('{"format":"ztab-backup/2"}') },
];

const mutate = (envelope: Buffer, change: (value: Record<string, unknown>) => void): Buffer => {
  const parsed: unknown = JSON.parse(envelope.toString('utf8'));
  if (typeof parsed !== 'object' || parsed === null) throw new Error('envelope is not an object');
  const copy: Record<string, unknown> = { ...parsed };
  change(copy);
  return Buffer.from(JSON.stringify(copy));
};

describe('prod-1 off-node envelope', () => {
  it('round-trips files and never carries plaintext', () => {
    const envelope = sealBackup('ztab-backup-2026-01-01T00-00-00-000Z', files, key);
    expect(envelope.toString('utf8')).not.toContain('archive bytes');
    expect(JSON.parse(envelope.toString('utf8'))).toMatchObject({ format: envelopeFormat, keyId: envelopeKeyId(key) });
    const opened = openBackup(envelope, key);
    expect(opened.snapshotId).toBe('ztab-backup-2026-01-01T00-00-00-000Z');
    expect(opened.files.map((file) => [file.name, file.data.toString('utf8')]).sort()).toEqual([
      ['manifest.json', '{"format":"ztab-backup/2"}'],
      ['pgdata.tar.gz', 'archive bytes'],
    ]);
  });

  it('is deterministic for a fixed iv and differs for a fresh one', () => {
    const iv = Buffer.alloc(12, 1);
    expect(sealBackup('snap', files, key, iv).equals(sealBackup('snap', [...files].reverse(), key, iv))).toBe(true);
    expect(sealBackup('snap', files, key).equals(sealBackup('snap', files, key))).toBe(false);
  });

  it('refuses a wrong key, a tampered ciphertext, and a swapped snapshot id', () => {
    const envelope = sealBackup('snap', files, key);
    expect(() => openBackup(envelope, otherKey)).toThrow(Prod1Failure);
    const tampered = mutate(envelope, (value) => {
      const ciphertext = Buffer.from(String(value.ciphertext), 'base64');
      ciphertext[0] = (ciphertext[0] ?? 0) ^ 1;
      value.ciphertext = ciphertext.toString('base64');
    });
    expect(() => openBackup(tampered, key)).toThrow(Prod1Failure);
    const renamed = mutate(envelope, (value) => {
      value.snapshotId = 'other';
    });
    expect(() => openBackup(renamed, key)).toThrow(Prod1Failure);
    expect(() => openBackup(Buffer.from('not json'), key)).toThrow(Prod1Failure);
  });

  it('accepts only a 32-byte base64 key', () => {
    expect(parseEnvelopeKey(`${key.toString('base64')}\n`).equals(key)).toBe(true);
    expect(() => parseEnvelopeKey(Buffer.alloc(16).toString('base64'))).toThrow(Prod1Failure);
    expect(() => parseEnvelopeKey('not base64!')).toThrow(Prod1Failure);
  });

  it('refuses duplicate file names', () => {
    expect(() => sealBackup('snap', [files[0] ?? { name: 'a', data: Buffer.alloc(0) }, files[0] ?? { name: 'a', data: Buffer.alloc(0) }], key)).toThrow(Prod1Failure);
  });
});
