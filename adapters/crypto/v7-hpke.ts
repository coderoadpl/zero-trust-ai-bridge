import type { KeyObject } from 'node:crypto';

import { Aes256Gcm, CipherSuite, DecapError, DeserializeError, DhkemP256HkdfSha256, HkdfSha256, OpenError } from '@hpke/core';
import { z } from 'zod';

const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const ecdh = { name: 'ECDH', namedCurve: 'P-256' };
const cryptoKeySchema = z.instanceof(CryptoKey);
const hpkePublicKey = (key: KeyObject) => cryptoKeySchema.parse(key.toCryptoKey(ecdh, true, []));
const hpkePrivateKey = (key: KeyObject) => cryptoKeySchema.parse(key.toCryptoKey(ecdh, false, ['deriveBits']));

export const sealV7DataKey = async (publicKey: KeyObject, info: Uint8Array, aad: Uint8Array, dataKey: ArrayBuffer | Uint8Array) => {
  const { enc, ct } = await suite.seal({ recipientPublicKey: hpkePublicKey(publicKey), info }, dataKey, aad);
  return { enc: Buffer.from(enc).toString('base64url'), wrappedKey: Buffer.from(ct).toString('base64url') };
};

export const openV7DataKey = async (
  pair: { key: KeyObject; publicKey: KeyObject },
  info: Uint8Array,
  aad: Uint8Array,
  wrapped: { enc: string; wrappedKey: string },
): Promise<Uint8Array<ArrayBuffer> | undefined> => {
  const recipientKey = {
    privateKey: hpkePrivateKey(pair.key),
    publicKey: hpkePublicKey(pair.publicKey),
  };
  try {
    const raw = await suite.open({ recipientKey, info, enc: Buffer.from(wrapped.enc, 'base64url') }, Buffer.from(wrapped.wrappedKey, 'base64url'), aad);
    return new Uint8Array(raw);
  } catch (error) {
    if (error instanceof OpenError || error instanceof DecapError || error instanceof DeserializeError) return undefined;
    throw error;
  }
};

export const checkV7HpkeVector = async (): Promise<boolean> => {
  // why: CFRG RFC 9180 test-vectors.json at 5f503c5c, base mode 16/1/2, first encryption
  const hex = (value: string) => Buffer.from(value, 'hex');
  const recipientKey = await suite.kem.deriveKeyPair(hex('a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3'));
  const info = hex('4f6465206f6e2061204772656369616e2055726e');
  const aad = hex('436f756e742d30');
  const expected = hex('4265617574792069732074727574682c20747275746820626561757479');
  const enc = hex('04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0');
  const ct = hex('58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f');
  return expected.equals(Buffer.from(await suite.open({ recipientKey, enc, info }, ct, aad)));
};
