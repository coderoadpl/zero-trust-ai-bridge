import { createHash, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';

import { uuidSchema } from '#core/domain/primitives.ts';
import { v7KeyPurposeSchema, type V7KeyPurpose } from '#core/domain/v7-identity.ts';

type KeyKind = 'public' | 'private';

export interface V7Key<Purpose extends V7KeyPurpose = V7KeyPurpose> {
  readonly tenantId: string;
  readonly purpose: Purpose;
  readonly key: KeyObject;
}

export const generateV7KeyPair = <Purpose extends V7KeyPurpose>(tenantId: string, purpose: Purpose) => {
  const tenant = uuidSchema.parse(tenantId);
  v7KeyPurposeSchema.parse(purpose);
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    publicKey: { tenantId: tenant, purpose, key: publicKey },
    privateKey: { tenantId: tenant, purpose, key: privateKey },
  };
};

export const boundV7Key = (binding: V7Key, tenantId: string, purpose: V7KeyPurpose, kind: KeyKind) => {
  const { key } = binding;
  if (binding.tenantId !== tenantId || binding.purpose !== purpose || key.type !== kind ||
    key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return undefined;
  const sourcePublicKey = kind === 'private' ? createPublicKey(key) : key;
  // why: OpenSSL can preserve a compressed SPKI; reimporting public JWK coordinates produces named-curve uncompressed SPKI.
  const publicKey = createPublicKey({ key: sourcePublicKey.export({ format: 'jwk' }), format: 'jwk' });
  const kid = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
  return { kid, key, publicKey };
};
