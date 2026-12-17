import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import type { V7Proposal, V7ParticipantRole } from '#core/contract/v7-enrollment.ts';
import type { V7KeyPurpose } from '#core/domain/v7-identity.ts';

import { boundV7Key, generateV7KeyPair, type V7Key } from './v7-keys.ts';

export const v7Digest = (kind: string, value: unknown) => createHash('sha256')
  .update(v7CanonicalBytes([v7Protocol, kind, value])).digest('base64url');

const v7Public = (key: V7Key) => key.key.export({ type: 'spki', format: 'der' }).toString('base64url');
const v7Private = (key: V7Key) => key.key.export({ type: 'pkcs8', format: 'der' }).toString('base64url');
export const v7NewKey = (tenantId: string, purpose: V7KeyPurpose) => {
  const pair = generateV7KeyPair(tenantId, purpose);
  return { pub: v7Public(pair.publicKey), priv: v7Private(pair.privateKey) };
};

export const v7PublicKey = (tenantId: string, purpose: V7KeyPurpose, spki: string) => {
  try {
    const key = createPublicKey({ key: Buffer.from(spki, 'base64url'), type: 'spki', format: 'der' });
    const bound = boundV7Key({ tenantId, purpose, key }, tenantId, purpose, 'public');
    return bound?.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') === spki ? bound : undefined;
  } catch {
    return undefined;
  }
};

export const v7PrivateKey = (tenantId: string, purpose: V7KeyPurpose, pkcs8: string, spki: string) => {
  const raw = Buffer.from(pkcs8, 'base64url');
  try {
    const key = createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' });
    const bound = boundV7Key({ tenantId, purpose, key }, tenantId, purpose, 'private');
    return bound?.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') === spki ? bound : undefined;
  } catch {
    return undefined;
  } finally {
    raw.fill(0);
  }
};

const es256 = { dsaEncoding: 'ieee-p1363' } as const;
type Signed<Kind extends string, Body> = { format: 7; kind: Kind; body: Body; signature: string };
const signingBytes = (kind: string, tenantId: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, tenantId, body]);

export const v7Sign = <Kind extends string, Body>(kind: Kind, tenantId: string, body: Body, key: NonNullable<ReturnType<typeof v7PrivateKey>>): Signed<Kind, Body> => ({
  format: 7, kind, body, signature: sign('sha256', signingBytes(kind, tenantId, body), { ...es256, key: key.key }).toString('base64url'),
});

export const v7Verify = (record: Signed<string, unknown>, tenantId: string, purpose: V7KeyPurpose, spki: string) => {
  const signer = v7PublicKey(tenantId, purpose, spki);
  return signer !== undefined && verify('sha256', signingBytes(record.kind, tenantId, record.body),
    { ...es256, key: signer.publicKey }, Buffer.from(record.signature, 'base64url'));
};

export const v7SigningPurpose = (role: V7ParticipantRole) => role === 'executor' ? 'executor-signing' : 'agent-signing';
export const v7RecipientPurpose = (role: V7ParticipantRole) => role === 'executor' ? 'executor-recipient' : 'agent-reply';
export const v7ProposalPin = (proposal: V7Proposal) => v7Digest('proposal-pin', proposal);
export const v7SignedDigest = (record: Signed<string, unknown>) => v7Digest(record.kind, record.body);
