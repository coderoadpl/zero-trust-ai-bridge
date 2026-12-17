import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7MailboxLimits, v7MailRecordSchema, v7ReceiptDispatchSchema } from './v7-mailbox.ts';
import { v7CompiledHaRead, v7CompiledRead, v7CompiledStatusRead, v7FixturePeerIdentitySchema, v7HaFixturePeerIdentitySchema, v7ReadOutcomeSchema } from './v7-scoped-read.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

export { v7EffectDeadline, type V7EffectDeadline } from './v7-scoped-read.ts';

export const v7DeviceTimeoutMs = 8_000;
export const v7IntentMs = 15 * 60_000;
export const v7ReceiptRecoveryDeadline = (intentExpiresAt: number) => Math.min(Number.MAX_SAFE_INTEGER, intentExpiresAt + v7MailboxLimits.ttlMs);
export const v7ReviewMs = 60_000;
const format = z.literal(7);
const time = z.int().positive();
const signature = v7Base64url(64);
const digest = v7DigestSchema;
const interval = { issuedAt: time, expiresAt: time };
const authority = {
  tenant: uuidSchema, executor: uuidSchema, executorCert: digest, credential: uuidSchema, agent: uuidSchema,
  grant: digest, epoch: time, owner: uuidSchema,
};
const resource = { pool: uuidSchema, secret: uuidSchema, staticVersion: z.literal(1) };
const request = {
  ...authority, ...resource, job: digest, reply: digest, profile: digest,
};
const read = v7CompiledRead;
const status = v7CompiledStatusRead;
const ha = v7CompiledHaRead;
const versionAndArgs = { operationVersion: z.literal(1), args: z.strictObject({}) };
const legacyOperation = { operation: z.literal(read.operation), projection: z.literal(read.projection), ...versionAndArgs };
const statusOperation = { operation: z.literal(status.operation), projection: z.literal(status.projection),
  mode: z.literal(status.mode), ...versionAndArgs };
const haOperation = { ...statusOperation, operation: z.literal(ha.operation) };
const purpose = z.string().regex(/^[\x20-\x7e]{1,160}$/u).refine((value) => value.trim() === value && value.length > 0);
export const v7AgentInputSchema = z.strictObject({ format, purpose });
export const v7JobIntentSchema = z.strictObject({
  format, kind: z.literal('job-intent'), signature,
  body: z.discriminatedUnion('operation', [
    z.strictObject({ ...request, ...legacyOperation, purpose, ...interval }),
    z.strictObject({ ...request, ...statusOperation, purpose, ...interval }),
    z.strictObject({ ...request, ...haOperation, purpose, ...interval }),
  ]),
});
export const v7ReviewOpenSchema = z.strictObject({ ...authority, intentId: digest, requestNonce: digest, ...interval });
const v7ApprovalBindingSchema = z.strictObject({
  ...request, intentId: digest, intentDigest: digest, reviewId: digest, effectDigest: digest, stateDigest: digest,
  nonce: digest, ...interval,
});
const commonEffect = { dataLeavingDevice: z.literal('bearer-credential-only'), irreversible: z.literal(false) };
const effect = z.discriminatedUnion('operation', [
  z.strictObject({ operation: legacyOperation.operation, operationVersion: z.literal(read.operationVersion),
    method: z.literal(read.method), origin: z.literal(read.origin), path: z.literal(read.path),
    fields: z.literal(read.fields), projection: legacyOperation.projection, ...commonEffect, peer: v7FixturePeerIdentitySchema }),
  z.strictObject({ ...commonEffect, ...statusOperation, method: z.literal(status.method), origin: z.literal(status.origin),
    path: z.literal(status.path), fields: z.literal(status.fields), peer: v7FixturePeerIdentitySchema }),
  z.strictObject({ ...commonEffect, ...haOperation, method: z.literal(ha.method), origin: z.literal(ha.origin),
    path: z.literal(ha.path), fields: z.literal(ha.fields), peer: v7HaFixturePeerIdentitySchema }),
]);
export const v7ApprovalChallengeSchema = z.strictObject({ binding: v7ApprovalBindingSchema, intent: v7JobIntentSchema, effect });
export const v7DeliveryRejectionSchema = z.strictObject({ format, delivery: digest, generation: time, pin: digest });
export type V7DeliveryRejection = z.infer<typeof v7DeliveryRejectionSchema>;
export const v7DecisionChoiceSchema = z.enum(['approve', 'deny']);
export const v7ApprovalDecisionSchema = z.strictObject({
  binding: v7ApprovalBindingSchema, challengeId: digest, decision: v7DecisionChoiceSchema, decidedAt: time,
});
const outcome = z.union([
  v7ReadOutcomeSchema,
  z.strictObject({ status: z.literal('denied') }),
]);
export const v7ApprovalReceiptSchema = z.strictObject({
  ...request, intentId: digest, intentDigest: digest, decisionId: digest, sequence: z.literal(1), previous: z.null(),
  signedAt: time, outcome,
});
export const v7OpaqueApprovalSchema = z.strictObject({
  format, kind: v7MailRecordSchema.shape.kind, signature,
  body: z.strictObject({ enc: v7Base64url(65), wrappedKey: v7Base64url(17, 16 * 1024) }),
});
const challengePin = z.strictObject({ binding: v7ApprovalBindingSchema, mail: v7MailRecordSchema });
const decisionPin = z.strictObject({ id: digest, recordDigest: digest, phase: z.enum(['reserved', 'finished', 'denied']), receipt: v7MailRecordSchema });
export const v7ApprovalJournalSchema = z.strictObject({
  format: z.literal(8), intent: v7MailRecordSchema, job: digest, expiresAt: time, challenge: challengePin.nullable(), decision: decisionPin.nullable(),
});
const v7ReceiptOutboxLimit = 4;
export const v7ReceiptOutboxSchema = z.array(z.strictObject({ decisionId: digest, decisionDigest: digest, binding: v7ApprovalBindingSchema,
  deadline: time, receipt: v7ReceiptDispatchSchema.shape.receipt })).max(v7ReceiptOutboxLimit);
export const v7ReceiptBatchSchema = z.strictObject({ format, receipts: z.array(v7ReceiptDispatchSchema).max(v7ReceiptOutboxLimit) });
export type V7ReceiptOutbox = z.infer<typeof v7ReceiptOutboxSchema>;

const exportPath = z.string().regex(/^\/[^\0]+$/u).max(4096);
export const v7OwnerReviewPinSchema = z.strictObject({
  format, intentId: digest.nullable(), reviewId: digest.nullable(), shown: digest.nullable(), clockFloor: time,
  decision: z.strictObject({ challengeId: digest, choice: v7DecisionChoiceSchema, mail: v7MailRecordSchema }).nullable().optional(),
  pending: z.strictObject({ intentId: digest, grant: digest, path: exportPath, expiresAt: time,
    mail: v7MailRecordSchema.extend({ kind: z.literal('review-open') }) }).optional(),
});
const receiptAuthority = z.strictObject(v7ApprovalReceiptSchema.omit({ job: true, intentId: true, intentDigest: true, decisionId: true,
  sequence: true, previous: true, signedAt: true, outcome: true }).shape);
const intentPin = z.strictObject({ job: digest, digest, ...interval, authority: receiptAuthority });
export const v7IntentExportSchema = z.strictObject({ path: exportPath, mail: v7MailRecordSchema.extend({ kind: z.literal('intent') }),
  intent: intentPin, inputDigest: digest });
export const v7AgentReceiptHistoryLimit = 32;
export type V7JobIntent = z.infer<typeof v7JobIntentSchema>;
export type V7ApprovalBinding = z.infer<typeof v7ApprovalBindingSchema>;
export type V7ApprovalChallenge = z.infer<typeof v7ApprovalChallengeSchema>;
export type V7ApprovalReceipt = z.infer<typeof v7ApprovalReceiptSchema>;
export type V7ApprovalJournal = z.infer<typeof v7ApprovalJournalSchema>;
