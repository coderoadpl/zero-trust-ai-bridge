import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7HaWriteEffectSchema, v7HaWriteOutcomeSchema } from './v7-ha-fleet-rest.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

const digest = v7DigestSchema;
const time = z.int().positive();
const spki = v7Base64url(91);
const mode = z.literal('live-write');
const scope = { installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema };
const interval = { issuedAt: time, expiresAt: time };
const effect = z.strictObject({ profile: z.literal('fixture.switch.set.v1'), method: z.literal('POST'),
  origin: z.literal('https://switch.fixture.invalid'), path: z.literal('/v1/switch'),
  body: z.strictObject({ enabled: z.boolean() }).readonly(), bodyDigest: digest,
  precondition: z.literal('if-state-digest-matches'), stateDigest: digest }).readonly();
const binding = z.strictObject({ ...scope, mode, policy: digest, epoch: time, grant: digest,
  limit: z.int().min(1).max(64), grantExpiresAt: time, agent: uuidSchema, credential: uuidSchema,
  agentSigning: spki, agentReply: spki, ownerSigning: spki, executor: uuidSchema, executorSigning: spki,
  effect, session: uuidSchema.optional() });
const signed = <Kind extends string, Body extends z.ZodType>(kind: Kind, body: Body) => z.strictObject({
  format: z.literal(7), kind: z.literal(kind), body, signature: v7Base64url(64),
});
const intent = signed('live-write-intent', z.strictObject({ binding, job: digest, nonce: digest, ...interval }));
const decision = signed('live-write-decision', z.strictObject({ intent: digest, decisionId: digest, ...interval }));
export const v7LiveWriteDeliverySchema = z.strictObject({ intent, decision });
export const v7LiveWriteCurrentSchema = z.strictObject({ binding, authorityExpiresAt: time, contact: z.strictObject(interval) });
export const v7LiveWriteOutcomeSchema = z.strictObject({ status: z.literal('applied') });
export const v7LiveWriteReceiptSchema = signed('live-write-receipt', z.strictObject({
  ...scope, mode, policy: digest, epoch: time, grant: digest, job: digest, nonce: digest, intent: digest, decisionId: digest,
  effect: digest, session: uuidSchema.optional(), sequence: time, previous: digest, signedAt: time, outcome: v7LiveWriteOutcomeSchema,
}));

const haBinding = binding.extend({ effect: v7HaWriteEffectSchema, purpose: z.enum(['own-host-reporter', 'synthetic-canary']) })
  .refine(({ purpose, effect: selected, session }) => selected.profile === 'ha.rest.report-submit.v1'
    ? purpose === 'own-host-reporter' && session === undefined
    : purpose === 'synthetic-canary' && session === selected.session);
const haIntent = signed('live-write-intent', intent.shape.body.extend({ binding: haBinding }));
export const v7HaWriteDeliverySchema = z.strictObject({ intent: haIntent, decision });
export const v7HaWriteCurrentSchema = v7LiveWriteCurrentSchema.extend({ binding: haBinding });
export const v7HaWriteReceiptSchema = signed('ha-live-write-receipt', v7LiveWriteReceiptSchema.shape.body.extend({
  outcome: v7HaWriteOutcomeSchema,
}));
