import { createHash, createPublicKey, timingSafeEqual, verify } from 'node:crypto';

import { v7ObjectId } from '#adapters/crypto/v7-object-id.ts';
import { v7SigningBytes } from '#core/contract/v7-record.ts';
import { v7RelayTokenSchema } from '#core/contract/v7-relay.ts';
import type { V7ObjectAuthority } from '#core/server/v7-objects.ts';

import type { V7RelayConfig } from './config.ts';

const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest();

export const relayAuthorization = (header: string | undefined, expected: string) => {
  if (!header?.startsWith('Bearer ')) return false;
  const token = v7RelayTokenSchema.safeParse(header.slice(7));
  return token.success && timingSafeEqual(sha256(Buffer.from(token.data, 'base64url')), Buffer.from(expected, 'base64url'));
};

export const createV7ObjectAuthority = (env: V7RelayConfig): V7ObjectAuthority => {
  const der = Buffer.from(env.ZTAB_V7_SIGNER_SPKI, 'base64url');
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  const jwk = key.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !key.export({ format: 'der', type: 'spki' }).equals(der)) {
    throw new Error('Invalid v7 public authority');
  }
  const kid = sha256(der).toString('base64url');
  return {
    accepts: (id, { body, signature }) => body.header.tenantId === env.ZTAB_V7_TENANT && body.signerKid === kid &&
      id === v7ObjectId(body) && verify('sha256', v7SigningBytes(body),
        { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')),
  };
};
