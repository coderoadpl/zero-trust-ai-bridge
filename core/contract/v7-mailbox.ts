import { z } from 'zod';

import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

export const v7MailboxLimits = Object.freeze({
  inboxCount: 32, inboxBytes: 256 * 1024, instanceCount: 128, instanceBytes: 1024 * 1024,
  ttlMs: 15 * 60_000, cleanupMs: 15_000, concurrentReads: 8, readTimeoutMs: 5_000, recordBytes: 40 * 1024, requestBytes: 56 * 1024,
});
export const v7MailboxRequestTimeoutMs = 10_000;
export const v7MailboxPath = '/v7/inbox/:inbox';
export const v7MailboxAckPath = '/v7/inbox/:inbox/ack';
export const v7MailboxMediaType = 'application/vnd.ztab.v7.mailbox+json';
export const v7InboxSchema = z.enum(['intents', 'review-opens', 'challenges', 'decisions', 'receipts']);
const kindSchema = z.enum(['intent', 'review-open', 'challenge', 'decision', 'receipt']);
export type V7MailboxRole = 'agent' | 'owner' | 'executor';
export type V7Inbox = z.infer<typeof v7InboxSchema>;
const routes = {
  intents: { sender: 'agent', receiver: 'executor', kind: 'intent' },
  'review-opens': { sender: 'owner', receiver: 'executor', kind: 'review-open' },
  challenges: { sender: 'executor', receiver: 'owner', kind: 'challenge' },
  decisions: { sender: 'owner', receiver: 'executor', kind: 'decision' },
  receipts: { sender: 'executor', receiver: 'agent', kind: 'receipt' },
} as const;
export const v7InboxRule = (inbox: V7Inbox) => routes[inbox];

export const v7MailRecordSchema = z.strictObject({
  format: z.literal(7), id: v7DigestSchema, kind: kindSchema, payload: v7Base64url(1, v7MailboxLimits.recordBytes),
});
const identifier = z.strictObject({ format: z.literal(7), id: v7DigestSchema });
export const v7MailAckSchema = identifier.extend({ delivery: v7DigestSchema });
export const v7MailStatusSchema = identifier.extend({ status: z.enum(['queued', 'acked']) });
export const v7MailPollSchema = z.union([
  z.strictObject({ format: z.literal(7), record: v7MailRecordSchema, delivery: v7DigestSchema }),
  z.strictObject({ format: z.literal(7), record: z.null(), delivery: z.null() }),
]);
export type V7MailRecord = z.infer<typeof v7MailRecordSchema>;
const receiptMail = v7MailRecordSchema.extend({ kind: z.literal('receipt'), payload: v7Base64url(1, 4096) });
export const v7ReceiptDispatchSchema = z.strictObject({ format: z.literal(7), receipt: receiptMail, deadline: z.int().positive() });
export const v7MailSendSchema = z.union([v7MailRecordSchema, v7ReceiptDispatchSchema]);
export type V7MailSend = z.infer<typeof v7MailSendSchema>;

const v7MailboxMetadataSchema = z.strictObject({
  inbox: v7InboxSchema, id: v7DigestSchema, digest: v7DigestSchema, deadline: z.int().positive(),
  bytes: z.int().min(258).max(256 + Math.ceil(v7MailboxLimits.recordBytes * 4 / 3)),
  acknowledgedDelivery: v7DigestSchema.nullable(),
});
export const v7MailboxSnapshotSchema = z.strictObject({
  format: z.literal(8), at: z.int().nonnegative(), entries: z.array(v7MailboxMetadataSchema).max(v7MailboxLimits.instanceCount),
}).refine(({ at, entries }) => {
  const inboxes = new Map<V7Inbox, { ids: Set<string>; bytes: number }>();
  let total = 0;
  for (const { inbox, id, deadline, bytes } of entries) {
    if (deadline <= at || deadline - at > v7MailboxLimits.ttlMs) return false;
    const lane = inboxes.get(inbox) ?? { ids: new Set<string>(), bytes: 0 };
    if (lane.ids.has(id) || lane.ids.size >= v7MailboxLimits.inboxCount) return false;
    lane.ids.add(id);
    lane.bytes += bytes;
    total += bytes;
    if (lane.bytes > v7MailboxLimits.inboxBytes || total > v7MailboxLimits.instanceBytes) return false;
    inboxes.set(inbox, lane);
  }
  return true;
});
export type V7MailboxMetadata = z.infer<typeof v7MailboxMetadataSchema>;
export type V7MailboxSnapshot = z.infer<typeof v7MailboxSnapshotSchema>;
