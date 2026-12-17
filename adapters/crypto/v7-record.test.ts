import { createHash, createPrivateKey, createPublicKey, createSecretKey, generateKeyPairSync, sign, verify } from 'node:crypto';

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { canonicalize } from '#core/domain/canonical-json.js';
import type { Result } from '#core/domain/result.js';
import {
  encodeV7StoredVersion, maxV7StaticValueBytes, parseV7StoredVersion, v7HeaderBytes, v7HpkeSuite, v7RecipientInfo, v7SigningBytes,
  type V7StaticHeader, type V7StoredVersion,
} from '#core/contract/v7-record.js';

import { checkV7HpkeVector, openV7DataKey, sealV7DataKey } from './v7-hpke.js';
import { boundV7Key, type V7Key } from './v7-keys.js';
import { openV7StoredVersion, sealV7StoredVersion } from './v7-record.js';

const header: V7StaticHeader = {
  tenantId: '00000000-0000-4000-8000-000000000001',
  poolId: '00000000-0000-4000-8000-000000000002',
  secretId: '00000000-0000-4000-8000-000000000003',
  version: 1,
  type: 'static',
  writeEpoch: 2,
  suite: v7HpkeSuite,
};
const { tenantId } = header;
const otherTenant = '00000000-0000-4000-8000-000000000004';
const fixedKey = (purpose: V7Key['purpose'], syntheticPkcs8: string) => {
  const key = createPrivateKey({ key: Buffer.from(syntheticPkcs8, 'base64url'), type: 'pkcs8', format: 'der' });
  return { privateKey: { tenantId, purpose, key }, publicKey: { tenantId, purpose, key: createPublicKey(key) } };
};
const owner = fixedKey('owner-signing', 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgK1BtZWaJkCsMhYetRmv5GemoxJPObX8G5dVZwAd9l1mhRANCAASC9IWvWfjT2ZiPUgdva5BZfFVr8QCLDRtG76w3OTt4XHEEpL6uOL1RzTVupNUdWh7IfUt2XxXBqhNwfWZgy-6M');
const executor = fixedKey('executor-recipient', 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEL9e92XM0hUVgwMgUb4XgyF9FNxoahhgQHedf2P6MmuhRANCAASm2W4Hvkel4cCIzJeys1uCxymYP8WI_sFW_bbVpQ0WjGqfwiOIFjNv7vL35lKbNz8JLXSH8N2SVdhMdQib6JJ3');
const recovery = fixedKey('recovery-recipient', 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKpvmGSCIoBAVf2pjyzBSbA9BOusbp2cIBM3E5A1efFehRANCAAT-ST2rEOMXct9Dzq7EV2QE3BQlY1a3wxgdFOUEOul9uM_iXI9KRFF0UiM9yN4_kv52WUpmszu8IemoFsvJbcuq');
const material = Buffer.from('offline synthetic sample');
const sealKeys = { author: owner.privateKey, executor: executor.publicKey, recovery: recovery.publicKey };
const openKeys = { expectedHeader: header, author: owner.publicKey, recipient: executor.privateKey };
const executorKid = 'dAKvXlYE4Zjk1Qesd347mmdK1wewnSA0bhTrw0w1u0A';
const v7FixtureInfo = (kid: string) => Buffer.from(JSON.stringify(['ztab/v7', 'stored-version', tenantId, kid]));
const v7FixtureAad = Buffer.from(JSON.stringify({
  poolId: header.poolId,
  secretId: header.secretId,
  suite: { aead: 2, kdf: 1, kem: 16 },
  tenantId,
  type: 'static',
  version: 1,
  writeEpoch: 2,
}));
const invalidSignature = { ok: false, error: { code: 'unauthorized', message: 'Invalid v7 record signature' } };
const invalidTag = { ok: false, error: { code: 'unauthorized', message: 'Invalid v7 record authentication tag' } };

const value = <T>(result: Result<T, unknown>): T => {
  if (!result.ok) throw new Error('Expected success');
  return result.value;
};
const makeWire = async () => value(await sealV7StoredVersion(header, material, sealKeys));
const signWire = (record: V7StoredVersion) => {
  const signature = sign('sha256', v7SigningBytes(record.body), { key: owner.privateKey.key, dsaEncoding: 'ieee-p1363' });
  return encodeV7StoredVersion({ ...record, signature: signature.toString('base64url') });
};
const flipBit = (encoded: string): string => {
  const input = Buffer.from(encoded, 'base64url');
  return Buffer.from(input.map((byte, index) => index === input.length - 1 ? byte ^ 1 : byte)).toString('base64url');
};

describe('v7 stored static version', () => {
  it('opens the CFRG base-mode 16/1/2 interoperability vector', async () => {
    await expect(checkV7HpkeVector()).resolves.toBe(true);
  });

  it('opens the PyHPKE 0.6.3 v7 vector and rejects independent changes to info and AAD', async () => {
    const pair = { key: executor.privateKey.key, publicKey: executor.publicKey.key };
    const wrapped = {
      enc: 'BMHC9RQjM6WvhX2yJTaXWMFJ58Y6gDqdhausWzn0mxeOczMEOYr5im2luisYE-pz-dK9Fl-6TEN07Qyqk0-X5UQ',
      wrappedKey: 'LcLk9k7tIK2Zlns0gMhUp471ima1R68LC6GVRC1-lIr6apR8qypsZ_gPtnYVRlKI',
    };
    const info = v7RecipientInfo(tenantId, executorKid);
    const aad = v7HeaderBytes(header);
    const expected = new Uint8Array(Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex'));
    await expect(openV7DataKey(pair, info, aad, wrapped)).resolves.toEqual(expected);
    await expect(openV7DataKey(pair, v7RecipientInfo(otherTenant, executorKid), aad, wrapped)).resolves.toBeUndefined();
    await expect(openV7DataKey(pair, info, v7HeaderBytes({ ...header, writeEpoch: 3 }), wrapped)).resolves.toBeUndefined();
  });

  it('seals v7 recipient wraps that open with RFC 9180 and independently encoded context bytes', async () => {
    const { body: { recipients } } = value(parseV7StoredVersion(await makeWire()));
    const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
    const open = async (binding: V7Key, wrap: typeof recipients[number], kid: string) => {
      const recipientKey = z.instanceof(CryptoKey).parse(binding.key.toCryptoKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']));
      const recipient = await suite.createRecipientContext({ recipientKey, info: v7FixtureInfo(kid), enc: Buffer.from(wrap.enc, 'base64url') });
      return Buffer.from(await recipient.open(Buffer.from(wrap.wrappedKey, 'base64url'), v7FixtureAad));
    };
    const recoveryKid = createHash('sha256').update(recovery.publicKey.key.export({ type: 'spki', format: 'der' })).digest('base64url');
    const activeKey = await open(executor.privateKey, recipients[0], executorKid);
    expect(activeKey).toHaveLength(32);
    expect(await open(recovery.privateKey, recipients[1], recoveryKid)).toEqual(activeKey);
  });

  it('authenticates the complete record and opens it with either of two distinct fixed recipient keys', async () => {
    const wire = await makeWire();
    const { body, signature } = value(parseV7StoredVersion(wire));
    const exportSpki = (binding: V7Key) => binding.key.export({ type: 'spki', format: 'der' });
    const kid = (binding: V7Key) => createHash('sha256').update(exportSpki(binding)).digest('base64url');
    expect(body.signerKid).toBe(kid(owner.publicKey));
    expect(body.recipients.map(({ kid }) => kid)).toEqual([kid(executor.publicKey), kid(recovery.publicKey)]);
    expect(Buffer.from(wire).includes(material)).toBe(false);
    expect(Buffer.from(signature, 'base64url')).toHaveLength(64);
    const signed = Buffer.from(canonicalize(['ztab/v7', 'stored-version', tenantId, body]));
    expect(verify('sha256', signed, { key: owner.publicKey.key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))).toBe(true);
    expect(value(await openV7StoredVersion(wire, openKeys))).toEqual(new Uint8Array(material));
    expect(value(await openV7StoredVersion(wire, { ...openKeys, recipient: recovery.privateKey }))).toEqual(new Uint8Array(material));
  });

  it.each([{ version: 2 }, { secretId: otherTenant }, { poolId: otherTenant }, { writeEpoch: 3 }])(
    'only opens a signed record when every header field matches the expected context (%j)',
    async (changes) => {
      const differentHeader = { ...header, ...changes };
      const matching = await makeWire();
      const different = value(await sealV7StoredVersion(differentHeader, material, sealKeys));
      expect(value(await openV7StoredVersion(matching, openKeys))).toEqual(new Uint8Array(material));
      expect(value(await openV7StoredVersion(different, { ...openKeys, expectedHeader: differentHeader }))).toEqual(new Uint8Array(material));
      const hpkeOpen = vi.spyOn(CipherSuite.prototype, 'open');
      try {
        await expect(openV7StoredVersion(different, openKeys)).resolves.toMatchObject({ error: { code: 'forbidden' } });
        expect(hpkeOpen).not.toHaveBeenCalled();
      } finally {
        hpkeOpen.mockRestore();
      }
    },
  );

  it('derives the same kid from compressed and uncompressed P-256 SPKI and refuses reuse across key purposes', async () => {
    const compressedSpki = Buffer.from('3039301306072a8648ce3d020106082a8648ce3d03010703220003a6d96e07be47a5e1c088cc97b2b35b82c729983fc588fec156fdb6d5a50d168c', 'hex');
    const key = createPublicKey({ key: compressedSpki, type: 'spki', format: 'der' });
    const compressed = { ...executor.publicKey, key };
    expect(boundV7Key(executor.privateKey, tenantId, 'executor-recipient', 'private')?.kid).toBe(executorKid);
    expect(boundV7Key(executor.publicKey, tenantId, 'executor-recipient', 'public')?.kid).toBe(executorKid);
    expect(boundV7Key(compressed, tenantId, 'executor-recipient', 'public')?.kid).toBe(executorKid);
    await expect(sealV7StoredVersion(header, material, {
      ...sealKeys, recovery: { ...compressed, purpose: 'recovery-recipient' },
    })).resolves.toMatchObject({ error: { code: 'forbidden' } });
  });

  it.each([false, true])('uses one dedicated data-key buffer and clears it even when a wrap fails (%s)', async (fail) => {
    const seal = vi.spyOn(CipherSuite.prototype, 'seal');
    if (fail) {
      seal.mockResolvedValueOnce({ enc: new ArrayBuffer(65), ct: new ArrayBuffer(48) })
        .mockRejectedValueOnce(new Error('Induced wrap failure'));
    }
    try {
      const result = sealV7StoredVersion(header, material, sealKeys);
      if (fail) await expect(result).rejects.toThrow('Induced wrap failure');
      else expect((await result).ok).toBe(true);
      expect(seal).toHaveBeenCalledTimes(2);
      const key = seal.mock.calls[0]?.[1];
      expect(key).toBeInstanceOf(ArrayBuffer);
      if (!(key instanceof ArrayBuffer)) throw new Error('Expected dedicated ArrayBuffer');
      expect(key.byteLength).toBe(32);
      expect(seal.mock.calls[1]?.[1]).toBe(key);
      expect(new Uint8Array(key)).toEqual(new Uint8Array(32));
    } finally {
      seal.mockRestore();
    }
  });

  it('uses a fresh data key per write and a fresh encapsulation per recipient and write', async () => {
    const first = value(parseV7StoredVersion(await makeWire())).body;
    const second = value(parseV7StoredVersion(await makeWire())).body;
    const keyPair = { key: executor.privateKey.key, publicKey: executor.publicKey.key };
    const unwrap = (body: typeof first) => openV7DataKey(keyPair, v7RecipientInfo(tenantId, body.recipients[0].kid), v7HeaderBytes(body.header), body.recipients[0]);
    const keys = await Promise.all([unwrap(first), unwrap(second)]);
    expect(keys.map((key) => key?.byteLength)).toEqual([32, 32]);
    expect(keys[0]).not.toEqual(keys[1]);
    expect(first.nonce).not.toBe(second.nonce);
    expect(new Set([...first.recipients, ...second.recipients].map(({ enc }) => enc)).size).toBe(4);
  });

  it('refuses wrong tenants, unknown signers, wrong key purposes and unrelated recipient keys', async () => {
    const wire = await makeWire();
    await expect(openV7StoredVersion(wire, { ...openKeys, expectedHeader: { ...header, tenantId: otherTenant } })).resolves.toMatchObject({ error: { code: 'forbidden' } });
    await expect(openV7StoredVersion(wire, { ...openKeys, author: { ...owner.publicKey, purpose: 'root-signing' } })).resolves.toEqual(invalidSignature);
    await expect(openV7StoredVersion(wire, { ...openKeys, author: { ...recovery.publicKey, purpose: 'owner-signing' } })).resolves.toEqual(invalidSignature);
    const recipients = [
      { ...executor.privateKey, tenantId: otherTenant },
      { ...executor.privateKey, purpose: 'executor-signing' },
      { ...executor.privateKey, purpose: 'recovery-recipient' },
      { ...recovery.privateKey, purpose: 'executor-recipient' },
      executor.publicKey,
    ] as const;
    for (const recipient of recipients) {
      await expect(openV7StoredVersion(wire, { ...openKeys, recipient })).resolves.toMatchObject({ error: { code: 'forbidden' } });
    }
  });

  it('refuses an invalid expected header', async () => {
    await expect(openV7StoredVersion(await makeWire(), { ...openKeys, expectedHeader: { ...header, version: 0 } }))
      .resolves.toMatchObject({ error: { code: 'validation' } });
  });

  it('will not seal for reused, non-P-256, non-EC, wrong-tenant or wrong-purpose keys', async () => {
    const wrongCurve = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey;
    const invalidRecipients = [
      { ...executor.publicKey, key: wrongCurve },
      { ...executor.publicKey, key: createSecretKey(Buffer.alloc(32)) },
      { ...executor.publicKey, key: generateKeyPairSync('ed25519').publicKey },
      { ...executor.publicKey, tenantId: otherTenant },
      { ...executor.publicKey, purpose: 'owner-review' },
      { ...executor.publicKey, key: recovery.publicKey.key },
    ] as const;
    for (const badExecutor of invalidRecipients) {
      await expect(sealV7StoredVersion(header, material, { ...sealKeys, executor: badExecutor })).resolves.toMatchObject({ error: { code: 'forbidden' } });
    }
    await expect(sealV7StoredVersion(header, material, { ...sealKeys, author: owner.publicKey })).resolves.toMatchObject({ error: { code: 'forbidden' } });
    await expect(sealV7StoredVersion(header, material, { ...sealKeys, recovery: executor.publicKey })).resolves.toMatchObject({ error: { code: 'forbidden' } });
    await expect(sealV7StoredVersion({ ...header, writeEpoch: 0 }, material, sealKeys)).resolves.toMatchObject({ error: { code: 'validation' } });
    for (const length of [0, maxV7StaticValueBytes + 1]) {
      await expect(sealV7StoredVersion(header, Buffer.alloc(length), sealKeys)).resolves.toMatchObject({ error: { code: 'validation' } });
    }
  });

  it('rejects invalid signatures and changes even to the other recipient’s wrap before opening', async () => {
    const record = value(parseV7StoredVersion(await makeWire()));
    await expect(openV7StoredVersion(encodeV7StoredVersion({ ...record, signature: flipBit(record.signature) }), openKeys)).resolves.toEqual(invalidSignature);
    const changedHeader = { ...record.body.header, version: 2 };
    await expect(openV7StoredVersion(encodeV7StoredVersion({ ...record, body: { ...record.body, header: changedHeader } }), openKeys)).resolves.toEqual(invalidSignature);
    const other = record.body.recipients[1];
    other.wrappedKey = flipBit(other.wrappedKey);
    await expect(openV7StoredVersion(encodeV7StoredVersion(record), openKeys)).resolves.toEqual(invalidSignature);
  });

  it('rejects a wrong HPKE tag, malformed encapsulated point and re-signed AAD change', async () => {
    const wire = await makeWire();
    const mutations = [
      (record: V7StoredVersion) => { record.body.recipients[0].wrappedKey = flipBit(record.body.recipients[0].wrappedKey); },
      (record: V7StoredVersion) => { record.body.recipients[0].enc = Buffer.alloc(65).toString('base64url'); },
      (record: V7StoredVersion) => { record.body.header.writeEpoch += 1; },
    ];
    for (const mutate of mutations) {
      const record = value(parseV7StoredVersion(wire));
      mutate(record);
      await expect(openV7StoredVersion(signWire(record), { ...openKeys, expectedHeader: record.body.header })).resolves.toEqual(invalidTag);
    }
  });

  it('rejects invalid value tags even when the owner signed valid wraps', async () => {
    const record = value(parseV7StoredVersion(await makeWire()));
    record.body.sealedValue = flipBit(record.body.sealedValue);
    await expect(openV7StoredVersion(signWire(record), openKeys)).resolves.toEqual(invalidTag);
  });

  it('binds the value to its header independently of the signed HPKE wraps', async () => {
    const record = value(parseV7StoredVersion(await makeWire()));
    const { body } = record;
    const recipient = boundV7Key(executor.privateKey, tenantId, 'executor-recipient', 'private');
    if (!recipient) throw new Error('Missing fixture key');
    const info = v7RecipientInfo(tenantId, recipient.kid);
    const dataKey = await openV7DataKey(recipient, info, v7HeaderBytes(body.header), body.recipients[0]);
    if (!dataKey) throw new Error('Missing fixture data key');
    body.header.version += 1;
    const aad = v7HeaderBytes(body.header);
    const [active, offline] = body.recipients;
    body.recipients = [
      { ...active, ...await sealV7DataKey(executor.publicKey.key, info, aad, dataKey) },
      { ...offline, ...await sealV7DataKey(recovery.publicKey.key, v7RecipientInfo(tenantId, offline.kid), aad, dataKey) },
    ];
    await expect(openV7StoredVersion(signWire(record), { ...openKeys, expectedHeader: body.header })).resolves.toEqual(invalidTag);
  });
});
