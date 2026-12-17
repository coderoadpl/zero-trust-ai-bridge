import { z } from 'zod';

import { hashSchema, isoDateTimeSchema, nullableIsoDateTimeSchema, uuidSchema } from './primitives.js';

export const OWNER_TOKEN_PREFIX = 'ztabo_';
export const OWNER_SETUP_CODE_PREFIX = 'ztabs_';
const OWNER_SECRET_LENGTH = 43;

const ownerSecretPattern = `[A-Za-z0-9_-]{${String(OWNER_SECRET_LENGTH)}}`;

export const ownerTokenValueSchema = z
  .string()
  .regex(new RegExp(`^${OWNER_TOKEN_PREFIX}[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_${ownerSecretPattern}$`, 'u'));

export const ownerSetupCodeValueSchema = z
  .string()
  .regex(new RegExp(`^${OWNER_SETUP_CODE_PREFIX}${ownerSecretPattern}$`, 'u'));

export const OwnerTokenSchema = z
  .object({
    id: uuidSchema,
    tokenHash: hashSchema,
    createdAt: isoDateTimeSchema,
    lastUsedAt: nullableIsoDateTimeSchema,
    revokedAt: nullableIsoDateTimeSchema,
  })
  .strict();

export const OwnerSessionSchema = z
  .object({
    id: uuidSchema,
    sessionHash: hashSchema,
    ownerTokenId: uuidSchema,
    createdAt: isoDateTimeSchema,
    lastSeenAt: isoDateTimeSchema,
    idleExpiresAt: isoDateTimeSchema,
    absoluteExpiresAt: isoDateTimeSchema,
    revokedAt: nullableIsoDateTimeSchema,
    peer: z.string().min(1),
  })
  .strict();

export type OwnerToken = z.infer<typeof OwnerTokenSchema>;

export type OwnerSession = z.infer<typeof OwnerSessionSchema>;
