import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';

export const v7DriveSetupEffect = Object.freeze({
  scope: 'https://www.googleapis.com/auth/drive.file',
  operation: 'files.create',
  name: 'ztab-drive-setup.txt',
  mimeType: 'text/plain',
  utf8: 'Zero Trust AI Bridge Drive setup\n',
} as const);

const effect = z.strictObject({
  scope: z.literal(v7DriveSetupEffect.scope), operation: z.literal(v7DriveSetupEffect.operation),
  name: z.literal(v7DriveSetupEffect.name), mimeType: z.literal(v7DriveSetupEffect.mimeType), utf8: z.literal(v7DriveSetupEffect.utf8),
});
const time = z.int().positive();
const digest = v7DigestSchema;
const visible = z.string().min(1).max(256).regex(/^[!-~]+$/u);
const publicPin = z.strictObject({ kid: digest, spki: v7Base64url(91) });
const member = { installationId: uuidSchema, principal: uuidSchema, signingKid: digest };
const generation = { tenantId: uuidSchema, familyId: uuidSchema, generationId: uuidSchema, generationDigest: digest };
const pins = z.strictObject({
  ...generation, poolId: uuidSchema, epoch: time, oauthAudience: digest,
  config: z.strictObject({ kind: z.literal('desktop'), clientId: visible, tokenEndpoint: z.literal('https://oauth2.googleapis.com/token') }),
  accountSubject: visible,
  owner: z.strictObject({ ...member, result: publicPin }),
  executor: z.strictObject({ ...member, recipientKid: digest }),
});

export const v7DriveSetupCurrent = z.strictObject({ pins, now: time });
export const v7DriveSetupReview = z.strictObject({ pins, effect, issuedAt: time, expiresAt: time, nonce: digest });
export const v7DriveSetupDecision = z.strictObject({
  format: z.literal(7), kind: z.literal('drive-setup-decision'), body: v7DriveSetupReview, signature: v7Base64url(64),
});
export const v7DriveSetupHead = z.strictObject({ ...generation, revision: time, headDigest: digest, writerEpoch: time });

export const v7DriveSetupApprovalBytes = (body: z.infer<typeof v7DriveSetupReview>) =>
  v7CanonicalBytes([v7Protocol, 'drive-setup-decision', body.pins.tenantId, body]);

export const v7DriveSetupFresh = ({ issuedAt, expiresAt }: z.infer<typeof v7DriveSetupReview>, now: number) =>
  issuedAt <= now && now < expiresAt && expiresAt - issuedAt <= 60_000;

export const v7DriveSetupResult = z.strictObject({ id: z.string().min(1).max(128).regex(/^[A-Za-z0-9_-]+$/u) });
const sealedResult = z.strictObject({ enc: v7Base64url(65), wrappedKey: v7Base64url(26, 160) });
export const v7DriveSetupSlotState = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('empty') }),
  z.strictObject({ kind: z.literal('pending'), approval: digest }),
  z.strictObject({ kind: z.literal('confirmed'), approval: digest, sealed: sealedResult }),
]);
export const v7DriveSetupSlotProof = z.strictObject({
  slot: digest, challenge: digest, state: v7DriveSetupSlotState, signature: v7Base64url(64),
});
export const v7DriveSetupProofBytes = ({ slot, challenge, state }: Omit<z.infer<typeof v7DriveSetupSlotProof>, 'signature'>) =>
  v7CanonicalBytes([v7Protocol, 'drive-setup-slot-proof', slot, challenge, state]);

export const v7DriveSetupResultBinding = (slot: string, approval: string, ownerKid: string) => ({
  info: v7CanonicalBytes([v7Protocol, 'drive-setup-owner-result', ownerKid]),
  aad: v7CanonicalBytes([v7Protocol, 'drive-setup-owner-result', slot, approval, ownerKid]),
});
