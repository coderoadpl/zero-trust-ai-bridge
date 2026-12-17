import { z } from 'zod';

import { ConstraintGrantSchema } from './constraints.js';
import { isoDateTimeSchema, nullableIsoDateTimeSchema, nonEmptyStringSchema, uuidSchema } from './primitives.js';

export const executionModeSchema = z.enum(['auto', 'approval']);

export const GrantSchema = ConstraintGrantSchema;

export const CredentialRateLimitSchema = z
  .object({
    requestsPerMinute: z.number().int().positive(),
    googleCallsPerMinute: z.number().int().positive(),
    googleCallsPerDay: z.number().int().positive(),
  })
  .strict();

export const CredentialSchema = z
  .object({
    id: uuidSchema,
    name: z.string().min(1).max(64),
    connectionId: uuidSchema.nullable(),
    secretHash: nonEmptyStringSchema,
    executionMode: executionModeSchema,
    grants: GrantSchema.array(),
    expiresAt: nullableIsoDateTimeSchema,
    rateLimit: CredentialRateLimitSchema,
    allowHighRiskAuto: z.boolean(),
    revokedAt: nullableIsoDateTimeSchema,
    createdAt: isoDateTimeSchema,
    lastUsedAt: isoDateTimeSchema,
  })
  .strict();

export type ExecutionMode = z.infer<typeof executionModeSchema>;

export type Grant = z.infer<typeof GrantSchema>;

export type CredentialRateLimit = z.infer<typeof CredentialRateLimitSchema>;

export type Credential = z.infer<typeof CredentialSchema>;
