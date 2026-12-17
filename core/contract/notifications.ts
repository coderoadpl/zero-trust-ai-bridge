import { z } from 'zod';

import { isoDateTimeSchema, uuidSchema } from '#core/domain/index.js';

export const NOTIFICATION_EVENTS = [
  'project.awaiting_approval',
  'connection.needs_reconnect',
  'project.execution_failed',
  'executor.crashed',
  'test',
] as const;

export const STORED_NOTIFICATION_EVENTS = [...NOTIFICATION_EVENTS, 'release.awaiting_approval'] as const;

export const NOTIFICATION_HEADERS = {
  delivery: 'x-ztab-delivery',
  timestamp: 'x-ztab-timestamp',
  signature: 'x-ztab-signature',
} as const;

const countSchema = z.number().int().nonnegative();

const notificationCountsSchema = z
  .object({
    items: countSchema,
    awaitingApproval: countSchema,
    failed: countSchema,
  })
  .strict();

const awaitingApprovalFields = {
  event: z.literal('project.awaiting_approval'),
  projectId: uuidSchema,
  connectionId: uuidSchema.nullable(),
  counts: notificationCountsSchema,
  status: z.literal('submitted'),
};

const needsReconnectFields = {
  event: z.literal('connection.needs_reconnect'),
  connectionId: uuidSchema,
};

const executionFailedFields = {
  event: z.literal('project.execution_failed'),
  projectId: uuidSchema,
  connectionId: uuidSchema.nullable(),
  counts: notificationCountsSchema,
  status: z.enum(['failed', 'partially_failed']),
};

const executorCrashedFields = {
  event: z.literal('executor.crashed'),
  projectId: uuidSchema,
};

const testFields = {
  event: z.literal('test'),
};

const releaseAwaitingApprovalFields = {
  event: z.literal('release.awaiting_approval'),
  releaseId: uuidSchema,
  profileId: uuidSchema,
  credentialId: uuidSchema,
};

export const notificationEventSchema = z.discriminatedUnion('event', [
  z.object(awaitingApprovalFields).strict(),
  z.object(needsReconnectFields).strict(),
  z.object(executionFailedFields).strict(),
  z.object(executorCrashedFields).strict(),
  z.object(testFields).strict(),
  z.object(releaseAwaitingApprovalFields).strict(),
]);

const envelopeFields = {
  v: z.literal(1),
  deliveryId: uuidSchema,
  at: isoDateTimeSchema,
};

export const notificationPayloadSchema = z.discriminatedUnion('event', [
  z.object({ ...envelopeFields, ...awaitingApprovalFields }).strict(),
  z.object({ ...envelopeFields, ...needsReconnectFields }).strict(),
  z.object({ ...envelopeFields, ...executionFailedFields }).strict(),
  z.object({ ...envelopeFields, ...executorCrashedFields }).strict(),
  z.object({ ...envelopeFields, ...testFields }).strict(),
  z.object({ ...envelopeFields, ...releaseAwaitingApprovalFields }).strict(),
]);

export const notificationTestOutputSchema = z
  .object({
    deliveryId: uuidSchema,
    event: z.literal('test'),
  })
  .strict();

export type NotificationEvent = z.output<typeof notificationEventSchema>;

export type NotificationPayload = z.output<typeof notificationPayloadSchema>;

export type NotificationCounts = z.output<typeof notificationCountsSchema>;

export type NotificationTestOutput = z.output<typeof notificationTestOutputSchema>;
