import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7IntentMs } from './v7-approval.ts';
import { v7HaReadEffectSchema, v7HaReadOutcomeSchema } from './v7-ha-fleet-rest.ts';
import { v7CompiledHaRead, v7CompiledStatusRead, v7FixturePeerIdentitySchema, v7HaFixturePeerIdentitySchema,
  v7ReadOutcomeSchema, v7StatusProjectionSchema } from './v7-scoped-read.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

const digest = v7DigestSchema;
const time = z.int().positive();
const spki = v7Base64url(91);
const mode = z.literal('auto');
const interval = { issuedAt: time, expiresAt: time };
const bounded = ({ issuedAt, expiresAt }: { issuedAt: number; expiresAt: number }) =>
  expiresAt > issuedAt && expiresAt - issuedAt <= v7IntentMs;
const signed = <Kind extends string, Body extends z.ZodType>(kind: Kind, body: Body) => z.strictObject({
  format: z.literal(7), kind: z.literal(kind), body, signature: v7Base64url(64),
});
const statusEffect = (profile: typeof v7CompiledStatusRead | typeof v7CompiledHaRead) => ({
  operationVersion: z.literal(profile.operationVersion), method: z.literal(profile.method),
  fields: z.literal(profile.fields), projection: z.literal(profile.projection),
  authorization: z.literal(profile.authorization), maximumCalls: z.literal(profile.maximumCalls),
});
const fixture = v7CompiledStatusRead;
const ha = v7CompiledHaRead;
const effect = z.discriminatedUnion('profile', [
  z.strictObject({ profile: z.literal('fixture.status.v1'), operation: z.literal(fixture.operation), ...statusEffect(fixture),
    origin: z.literal(fixture.origin), path: z.literal(fixture.path), peer: v7FixturePeerIdentitySchema }),
  z.strictObject({ profile: z.literal('ha.rest.status.v1'), operation: z.literal(ha.operation), ...statusEffect(ha),
    origin: z.literal(ha.origin), path: z.literal(ha.path), peer: v7HaFixturePeerIdentitySchema }),
]);
const scope = { installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema };
const binding = z.strictObject({ ...scope, mode, roster: digest, epoch: time, secret: uuidSchema, staticVersion: z.literal(1),
  ownerSigning: spki, executor: uuidSchema, executorSigning: spki, executorRecipient: spki,
  agent: uuidSchema, credential: uuidSchema, agentSigning: spki, agentReply: spki, effect });
const grantBody = z.strictObject({ binding, ...interval, limit: z.int().min(1).max(64) }).refine(bounded);
export const v7AutoGrantSchema = signed('auto-read-grant', grantBody);
const requestCoordinates = { ...scope, mode, grant: digest, job: digest, nonce: digest };
export const v7AutoRequestSchema = signed('auto-read-request', z.strictObject({ ...requestCoordinates, ...interval }).refine(bounded));
export const v7AutoDeliverySchema = z.strictObject({ grant: v7AutoGrantSchema, request: v7AutoRequestSchema });
export const v7AutoCurrentSchema = z.strictObject({ binding, grant: digest, authorityExpiresAt: time,
  contact: z.strictObject(interval) });
export const v7AutoOutcomeSchema = v7ReadOutcomeSchema.refine((value) =>
  value.status !== 'ok' || v7StatusProjectionSchema.safeParse(value.projection).success);
export const v7AutoReceiptSchema = signed('auto-read-receipt', z.strictObject({ ...requestCoordinates, request: digest,
  sequence: time, previous: digest, signedAt: time, outcome: v7AutoOutcomeSchema }));

const haBinding = binding.extend({ effect: v7HaReadEffectSchema, policy: digest,
  purpose: z.enum(['scheduled-checkin', 'verify', 'rest-exact-snapshot']) }).refine(({ purpose, effect }) =>
  purpose !== 'rest-exact-snapshot' || effect.profile === 'ha.rest.state-get.v1');
const haGrant = signed('auto-read-grant', z.strictObject({ binding: haBinding, ...interval, limit: z.int().min(1).max(64) })
  .refine((value) => bounded(value) && (value.binding.purpose !== 'rest-exact-snapshot' || value.limit === 1)));
export const v7HaAutoDeliverySchema = z.strictObject({ grant: haGrant, request: v7AutoRequestSchema })
  .refine(({ grant, request }) => grant.body.binding.purpose !== 'rest-exact-snapshot' ||
    request.body.expiresAt - request.body.issuedAt <= 10_000);
export const v7HaAutoCurrentSchema = v7AutoCurrentSchema.extend({ binding: haBinding });
export const v7HaAutoReceiptSchema = signed('ha-auto-read-receipt', v7AutoReceiptSchema.shape.body.extend({
  profile: digest, outcome: v7HaReadOutcomeSchema,
}));
