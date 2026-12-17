import { z } from 'zod';

import { EncryptedBlobSchema } from './encrypted-blob.js';
import { operationProviderId } from './operations/index.js';
import { isoDateTimeSchema, nullableIsoDateTimeSchema, uuidSchema } from './primitives.js';

export const googleConnectionStatusSchema = z.enum(['active', 'needs_reconnect', 'revoked']);
const operationProviderIdSchema = z.string().min(1).refine(operationProviderId, 'unknown provider');
export const operationProviderSetSchema = operationProviderIdSchema
  .array()
  .min(1)
  .refine((providers) => new Set(providers).size === providers.length, 'duplicate provider');

export const GoogleConnectionSchema = z
  .object({
    id: uuidSchema,
    label: z.string().min(1).max(64),
    accountEmail: z.email(),
    providers: operationProviderSetSchema,
    grantedScopes: z.string().min(1).array(),
    refreshTokenCipher: EncryptedBlobSchema,
    accessTokenCipher: EncryptedBlobSchema.nullable(),
    accessTokenExpiresAt: nullableIsoDateTimeSchema,
    status: googleConnectionStatusSchema,
    refreshTokenIssuedAt: isoDateTimeSchema,
    createdAt: isoDateTimeSchema,
    lastRefreshedAt: isoDateTimeSchema,
    lastUsedAt: isoDateTimeSchema,
  })
  .strict();

export type GoogleConnectionStatus = z.infer<typeof googleConnectionStatusSchema>;

export type GoogleConnection = z.infer<typeof GoogleConnectionSchema>;
