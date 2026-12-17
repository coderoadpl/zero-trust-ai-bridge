import { z } from 'zod';

import { executionModeSchema } from './credential.js';
import { hashSchema, nullableIsoDateTimeSchema, uuidSchema } from './primitives.js';

export const projectStatusSchema = z.enum([
  'draft',
  'submitted',
  'approved',
  'partially_approved',
  'rejected',
  'executing',
  'executed',
  'partially_failed',
  'failed',
  'undone',
  'partially_undone',
  'cancelled',
  'expired',
]);

export const ProjectSchema = z
  .object({
    id: uuidSchema,
    name: z.string().min(1).max(120),
    credentialId: uuidSchema,
    connectionId: uuidSchema.nullable(),
    status: projectStatusSchema,
    note: z.string().max(2000).nullable(),
    createdAt: nullableIsoDateTimeSchema,
    submittedAt: nullableIsoDateTimeSchema,
    decidedAt: nullableIsoDateTimeSchema,
    startedAt: nullableIsoDateTimeSchema,
    finishedAt: nullableIsoDateTimeSchema,
    expiresAt: nullableIsoDateTimeSchema,
    projectHash: hashSchema.nullable(),
    previewedAt: nullableIsoDateTimeSchema,
    boundExecutionMode: executionModeSchema.nullable(),
    boundAllowHighRiskAuto: z.boolean().nullable(),
  })
  .strict();

export type ProjectStatus = z.infer<typeof projectStatusSchema>;

export type Project = z.infer<typeof ProjectSchema>;

export const isProjectExpiredAt = (expiresAt: string | null, nowIso: string): boolean =>
  expiresAt !== null && Date.parse(nowIso) > Date.parse(expiresAt);
