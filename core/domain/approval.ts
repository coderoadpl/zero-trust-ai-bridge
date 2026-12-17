import { z } from 'zod';

import { hashSchema, isoDateTimeSchema, nullableIsoDateTimeSchema, nonEmptyStringSchema, uuidSchema } from './primitives.js';

export const approvalDecisionSchema = z.enum(['approve', 'reject']);

export const ApprovalSchema = z
  .object({
    id: uuidSchema,
    projectId: uuidSchema,
    operationRecordId: uuidSchema,
    decision: approvalDecisionSchema,
    boundCredentialId: uuidSchema,
    boundOperationId: nonEmptyStringSchema,
    boundInputHash: hashSchema,
    boundResourceIds: z.string().array(),
    boundConstraintsHash: hashSchema,
    boundRegistryVersion: nonEmptyStringSchema,
    boundPreStateHash: hashSchema.nullable(),
    allowStale: z.boolean(),
    nonce: nonEmptyStringSchema,
    expiresAt: isoDateTimeSchema,
    consumedAt: nullableIsoDateTimeSchema,
    decidedAt: isoDateTimeSchema,
  })
  .strict();

export type ApprovalDecision = z.infer<typeof approvalDecisionSchema>;

export type Approval = z.infer<typeof ApprovalSchema>;
