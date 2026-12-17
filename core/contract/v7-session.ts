import { z } from 'zod';

import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';

export const v7SessionLimits = Object.freeze({
  sessions: 16, sessionsPerPeer: 4, frames: 64, frameBytes: 64 * 1024, wireBytes: 68 * 1024,
  ttlMs: 5 * 60_000, requestMs: 5_000, concurrentReads: 8, concurrentReadsPerPeer: 2,
});
export const v7SessionMediaType = 'application/vnd.ztab.v7.session+json';
export const v7SessionPaths = Object.freeze({ frames: '/v7/sessions/:session/frames', ack: '/v7/sessions/:session/ack', hint: '/v7/sessions/:session/hint' });
const v7SessionIdSchema = z.uuidv4().regex(/^[0-9a-f-]+$/u);
export const v7SessionRoleSchema = z.enum(['agent', 'executor']);
export type V7SessionRole = z.infer<typeof v7SessionRoleSchema>;
const roles = v7SessionRoleSchema.options;
export const otherV7SessionRole = (role: V7SessionRole): V7SessionRole => role === 'agent' ? 'executor' : 'agent';
export const matchV7SessionTarget = (method: string | undefined, target: string | undefined) => {
  const match = /^\/v7\/sessions\/([0-9a-f-]{36})\/(frames|ack|hint)$/u.exec(target ?? '');
  if (!match || match[0] !== target) return undefined;
  const id = v7SessionIdSchema.safeParse(match[1]);
  const allowed = match[2] === 'frames' ? method === 'POST' || method === 'GET' : method === (match[2] === 'ack' ? 'POST' : 'GET');
  return id.success && allowed ? id.data : undefined;
};

const positive = z.int().positive();
const peer = z.tuple([v7SessionIdSchema, v7DigestSchema, v7DigestSchema]);
const binding = z.strictObject({
  tenant: v7SessionIdSchema, session: v7SessionIdSchema, relayInstance: v7DigestSchema,
  grant: v7DigestSchema, epoch: positive, expiresAt: positive,
  peers: z.tuple([peer, peer]),
});
export const v7SessionPeer = ({ peers }: z.infer<typeof binding>, role: V7SessionRole) => {
  const [id, signingKid, recipientKid] = peers[role === 'agent' ? 0 : 1];
  return { id, signingKid, recipientKid };
};
const uniquePeers = ({ peers: [[agentId, agentSigner, agentRecipient], [executorId, executorSigner, executorRecipient]] }: z.infer<typeof binding>) =>
  agentId !== executorId && new Set([agentSigner, agentRecipient, executorSigner, executorRecipient]).size === 4;
export const v7SessionBindingSchema = binding.refine(uniquePeers);
export type V7SessionBinding = z.infer<typeof v7SessionBindingSchema>;
const authority = z.strictObject({ tokenDigest: v7DigestSchema, signerSpki: v7Base64url(91) });
export const v7SessionAdmissionSchema = z.strictObject({ binding: v7SessionBindingSchema, credentials: z.strictObject({ agent: authority, executor: authority }) })
  .refine(({ credentials }) => credentials.agent.tokenDigest !== credentials.executor.tokenDigest);
export type V7SessionAdmission = z.infer<typeof v7SessionAdmissionSchema>;

const format = z.literal(7);
const context = { command: v7SessionIdSchema, subscription: v7SessionIdSchema.nullable() };
const headerSchema = z.strictObject({
  binding: v7SessionBindingSchema, ...context, direction: v7SessionRoleSchema, sequence: positive,
});
export type V7SessionHeader = z.infer<typeof headerSchema>;
export const v7SessionSealSchema = z.strictObject({ nonce: v7Base64url(12), ciphertext: v7Base64url(17, 49 * 1024),
  enc: v7Base64url(65), wrappedKey: v7Base64url(48),
});
const sealedBody = v7SessionSealSchema.extend({ format, header: headerSchema });
export type V7SessionSealed = z.infer<typeof sealedBody>;
export const v7SessionFrameSchema = sealedBody.extend({ signature: v7Base64url(64) });
export type V7SessionFrame = z.infer<typeof v7SessionFrameSchema>;
export const v7SessionSignBytes = ({ format, header, nonce, ciphertext, enc, wrappedKey }: V7SessionSealed) =>
  v7CanonicalBytes([v7Protocol, 'session-frame', header.binding.tenant, { format, header, nonce, ciphertext, enc, wrappedKey }]);
export const v7SessionSealContext = (header: V7SessionHeader) => {
  const recipient = v7SessionPeer(header.binding, otherV7SessionRole(header.direction)).recipientKid;
  return { recipient, aad: v7CanonicalBytes(header), info: v7CanonicalBytes([v7Protocol, 'session-frame', header.binding.tenant, recipient]) };
};
export const sameV7SessionBinding = (expected: V7SessionBinding, actual: V7SessionBinding) =>
  expected.tenant === actual.tenant && expected.session === actual.session && expected.relayInstance === actual.relayInstance &&
  expected.grant === actual.grant && expected.epoch === actual.epoch && expected.expiresAt === actual.expiresAt && roles.every((role) => {
    const left = v7SessionPeer(expected, role);
    const right = v7SessionPeer(actual, role);
    return left.id === right.id && left.signingKid === right.signingKid && left.recipientKid === right.recipientKid;
  });

const identity = z.strictObject({ format, session: v7SessionIdSchema, direction: v7SessionRoleSchema, sequence: positive, digest: v7DigestSchema });
export const v7SessionAckSchema = identity.extend({ delivery: v7DigestSchema });
export type V7SessionAck = z.infer<typeof v7SessionAckSchema>;
export const v7SessionReceipt = ({ format, session, direction, sequence, digest, delivery }: V7SessionAck): V7SessionAck =>
  ({ format, session, direction, sequence, digest, delivery });
export const sameV7SessionDelivery = (left: V7SessionAck, right: V7SessionAck) => left.session === right.session &&
  left.direction === right.direction && left.sequence === right.sequence && left.digest === right.digest && left.delivery === right.delivery;
const terminal = z.strictObject({ format, status: z.literal('resubscribe_required') });
export const v7SessionTerminal = Object.freeze(terminal.parse({ format: 7, status: 'resubscribe_required' }));
export const v7SessionSendSchema = z.union([terminal, identity.extend({ status: z.enum(['queued', 'duplicate']) })]);
export const v7SessionAckReplySchema = z.union([terminal, v7SessionAckSchema.extend({ status: z.literal('acked') })]);
export const v7SessionPollSchema = z.discriminatedUnion('status', [terminal, z.strictObject({ format, status: z.literal('empty') }),
  v7SessionAckSchema.extend({ status: z.literal('frame'), frame: v7SessionFrameSchema })]);

const text = z.string().max(4096);
const v7SessionPayloadSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('echo'), text }), z.strictObject({ kind: z.literal('reply'), text }),
  z.strictObject({ kind: z.literal('subscribe') }), z.strictObject({ kind: z.literal('subscribed') }),
  z.strictObject({ kind: z.literal('unsubscribe') }), z.strictObject({ kind: z.literal('unsubscribed') }),
  z.strictObject({ kind: z.literal('event'), text }),
]);
export const v7SessionMessageSchema = z.strictObject({ ...context, payload: v7SessionPayloadSchema });
export type V7SessionMessage = z.infer<typeof v7SessionMessageSchema>;
const payloadPolicy = {
  echo: { sender: 'agent', subscription: false }, reply: { sender: 'executor', subscription: false },
  subscribe: { sender: 'agent', subscription: true }, subscribed: { sender: 'executor', subscription: true },
  unsubscribe: { sender: 'agent', subscription: true }, unsubscribed: { sender: 'executor', subscription: true },
  event: { sender: 'executor', subscription: true },
} as const;
export const validV7SessionMessage = (sender: V7SessionRole, message: V7SessionMessage) => {
  const policy = payloadPolicy[message.payload.kind];
  return policy.sender === sender && policy.subscription === (message.subscription !== null);
};
