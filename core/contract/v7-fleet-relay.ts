import { z } from 'zod';

import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';

export const fleetRelayLimits = Object.freeze({
  principals: 32, inboxCount: 32, inboxBytes: 256 * 1024, instanceCount: 128, instanceBytes: 1024 * 1024,
  metadataBytes: 512, recordBytes: 40 * 1024, ttlMs: 15 * 60_000, cleanupMs: 15_000,
  proofMs: 10_000, ioMs: 5_000, active: 8, nonces: 512, snapshotBytes: 96 * 1024,
});
export const fleetRelayMediaType = 'application/vnd.ztab.v7.fleet-relay+json';
export const fleetRelayPaths = {
  inbox: '/v7/fleet/inboxes/:id', inboxAck: '/v7/fleet/inboxes/:id/ack',
  frames: '/v7/fleet/sessions/:id/frames', framesAck: '/v7/fleet/sessions/:id/ack',
} as const;
export const fleetRelayTarget = (route: keyof typeof fleetRelayPaths, id: string) => fleetRelayPaths[route].replace(':id', id);
export const fleetRelayIdSchema = z.uuidv4().regex(/^[0-9a-f-]+$/u);
const identity = { tenant: fleetRelayIdSchema, principal: fleetRelayIdSchema };
const scope = z.strictObject(identity);
export const fleetRelayIdentity = ({ tenant, principal }: z.infer<typeof scope>) => `${tenant}/${principal}`;
const role = z.enum(['agent', 'owner', 'executor']);
const kinds = z.enum(['intent', 'review-open', 'challenge', 'decision', 'receipt']);
const unique = (values: string[]) => new Set(values).size === values.length;
const permission = z.strictObject({ recipient: fleetRelayIdSchema, kinds: z.array(kinds).min(1).max(kinds.options.length).refine(unique) });
const pin = scope.extend({
  role, inbox: v7DigestSchema, signerSpki: v7Base64url(91), recipientKid: v7DigestSchema,
  sends: z.array(permission).max(fleetRelayLimits.principals - 1).refine((rules) => unique(rules.map(({ recipient }) => recipient))),
});
export type FleetRelayPin = z.infer<typeof pin>;
export const fleetRelayPinsSchema = z.array(pin).min(1).max(fleetRelayLimits.principals).refine((pins) =>
  unique(pins.map(fleetRelayIdentity)) && unique(pins.map(({ inbox }) => inbox)) &&
  unique(pins.map(({ signerSpki }) => signerSpki)) && unique(pins.map(({ recipientKid }) => recipientKid)));
export const fleetRelayClientSchema = scope.extend({ instance: v7DigestSchema });
export const fleetRelayProofSchema = scope.extend({ digest: v7DigestSchema, nonce: v7DigestSchema, expiresAt: z.int().positive() });
export const fleetRelaySignatureSchema = v7Base64url(64);
export const fleetRelaySignBytes = (instance: string, method: 'GET' | 'POST', target: string, proof: z.infer<typeof fleetRelayProofSchema>) =>
  v7CanonicalBytes([v7Protocol, 'fleet-relay-request', instance, method, target, proof]);

export const fleetRelayDirection = {
  intent: ['agent', 'executor'], 'review-open': ['owner', 'executor'], challenge: ['executor', 'owner'],
  decision: ['owner', 'executor'], receipt: ['executor', 'agent'],
} as const;
const format = z.literal(7);
const ciphertext = v7Base64url(1, fleetRelayLimits.recordBytes);
const recordId = z.strictObject({ format, id: v7DigestSchema });
export const fleetRelayRecordSchema = recordId.extend({ recipient: fleetRelayIdSchema, kind: kinds, ciphertext });
export const fleetRelayAckSchema = recordId.extend({ sender: fleetRelayIdSchema, lease: v7DigestSchema });
export const fleetRelayStatusSchema = recordId.extend({ status: z.enum(['queued', 'acked']) });
export const fleetRelayPollSchema = z.discriminatedUnion('status', [
  z.strictObject({ format, status: z.literal('empty') }),
  z.strictObject({ format, status: z.literal('record'), sender: fleetRelayIdSchema, lease: v7DigestSchema, record: fleetRelayRecordSchema }),
]);

const entry = z.strictObject({ tenant: fleetRelayIdSchema, sender: fleetRelayIdSchema, inbox: v7DigestSchema,
  id: v7DigestSchema, recipient: fleetRelayIdSchema, kind: kinds, digest: v7DigestSchema,
  expiresAt: z.int().positive(), bytes: z.int().min(2).max(Math.ceil(fleetRelayLimits.recordBytes * 4 / 3)), ack: v7DigestSchema.nullable(),
});
export type FleetRelayEntry = z.infer<typeof entry>;
export const fleetRelayEntryKey = ({ tenant, sender, inbox, id }: Pick<FleetRelayEntry, 'tenant' | 'sender' | 'inbox' | 'id'>) =>
  `${tenant}/${sender}/${inbox}/${id}`;
export const fleetRelayWithinLimits = (entries: readonly FleetRelayEntry[]) => {
  if (entries.length > fleetRelayLimits.instanceCount) return false;
  const inboxes = new Map<string, { count: number; bytes: number }>();
  let bytes = 0;
  for (const entry of entries) {
    const size = fleetRelayLimits.metadataBytes + (entry.ack === null ? entry.bytes : 0);
    const inbox = inboxes.get(entry.inbox) ?? { count: 0, bytes: 0 };
    inbox.count++;
    inbox.bytes += size;
    bytes += size;
    if (inbox.count > fleetRelayLimits.inboxCount || inbox.bytes > fleetRelayLimits.inboxBytes || bytes > fleetRelayLimits.instanceBytes) return false;
    inboxes.set(entry.inbox, inbox);
  }
  return true;
};
export const fleetRelaySnapshotSchema = z.strictObject({
  version: z.literal(1), at: z.int().nonnegative(), entries: z.array(entry).max(fleetRelayLimits.instanceCount),
  revoked: z.array(scope).max(fleetRelayLimits.principals),
}).refine(({ at, entries, revoked }) => unique(entries.map(fleetRelayEntryKey)) && unique(revoked.map(fleetRelayIdentity)) &&
  entries.every(({ expiresAt }) => expiresAt > at && expiresAt - at <= fleetRelayLimits.ttlMs) && fleetRelayWithinLimits(entries));
export type FleetRelaySnapshot = z.infer<typeof fleetRelaySnapshotSchema>;
