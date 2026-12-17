import { z } from 'zod';

import { v7DriveSetupCurrent, v7DriveSetupEffect, v7DriveSetupResult } from './v7-drive-setup.ts';
import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';

const digest = v7DigestSchema;
const time = z.int().positive();
const signature = v7Base64url(64);
const window = { issuedAt: time, expiresAt: time };
const exactRead = {
  scope: 'https://www.googleapis.com/auth/drive.file', origin: 'https://www.googleapis.com',
  method: 'GET', operation: 'files.get', fields: 'id,mimeType,trashed,version',
} as const;

export const v7DrivePreviewEffect = (fileId: string) => Object.freeze({ ...exactRead, fileId });

export const v7DrivePreviewMetadata = v7DriveSetupResult.extend({
  mimeType: z.string().max(128).regex(/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+-]+$/u)
    .refine((value) => !['application/vnd.google-apps.folder', 'application/vnd.google-apps.shortcut'].includes(value.toLowerCase())),
  trashed: z.literal(false), version: z.string().max(20).regex(/^[1-9][0-9]*$/u),
});

export const v7DriveSelection = z.strictObject({
  format: z.literal(7), kind: z.literal('drive-file-selection'), signature,
  body: z.strictObject({ ...window, pins: v7DriveSetupCurrent.shape.pins, source: digest,
    scope: z.literal(v7DriveSetupEffect.scope), fileId: v7DriveSetupResult.shape.id }),
});

const grantBase = z.strictObject({ ...window, selection: digest, effect: digest, limit: z.literal(1) });
export const v7DrivePreviewGrant = z.strictObject({
  format: z.literal(7), kind: z.literal('drive-preview-grant'), body: grantBase, signature,
});
export const v7DriveUseGrant = z.strictObject({
  format: z.literal(7), kind: z.literal('drive-use-grant'), body: grantBase.extend({ preview: digest }), signature,
});

export const v7DrivePreviewReview = z.strictObject({
  format: z.literal(7), kind: z.literal('drive-preview-review'), signature,
  body: z.strictObject({ selection: digest, effect: digest, state: digest, reservation: digest, expiresAt: time,
    rereadLimit: z.literal(1) }),
});

export const v7DrivePreviewSpend = z.discriminatedUnion('stage', [
  z.strictObject({ stage: z.literal('empty') }),
  z.strictObject({ stage: z.literal('selected'), selection: digest, clock: time }),
  z.strictObject({ stage: z.literal('preview'), selection: digest, reservation: digest, clock: time }),
  z.strictObject({ stage: z.literal('used'), selection: digest, reservation: digest, clock: time }),
]);

export const v7DrivePreviewProof = z.strictObject({ slot: digest, challenge: digest, state: v7DrivePreviewSpend, signature });
export const v7DrivePreviewProofBytes = ({ slot, challenge, state }: Omit<z.infer<typeof v7DrivePreviewProof>, 'signature'>) =>
  v7CanonicalBytes([v7Protocol, 'drive-preview-checkpoint', slot, challenge, state]);

export const v7DrivePreviewSigningBytes = (kind: string, tenantId: string, body: unknown) =>
  v7CanonicalBytes([v7Protocol, kind, tenantId, body]);

export const v7DrivePreviewBinding = (ownerKid: string, selection: string) => ({
  info: v7CanonicalBytes([v7Protocol, 'drive-preview-owner-review', ownerKid]),
  aad: v7CanonicalBytes([v7Protocol, 'drive-preview-owner-review', ownerKid, selection]),
});
