import { z } from 'zod';

import { v7DigestSchema } from './v7-wire.ts';

const effectDeadline = Symbol('v7 effect deadline');
export type V7EffectDeadline = { readonly [effectDeadline]: true; readonly at: number };
export const v7EffectDeadline = (...bounds: readonly number[]): V7EffectDeadline =>
  ({ [effectDeadline]: true, at: Math.min(Number.MAX_SAFE_INTEGER, ...bounds) });

export const classifyV7EffectTime = (sampled: number | undefined, { at: deadline }: V7EffectDeadline, signedFloor = sampled, minimum = 1) => {
  if (sampled === undefined || !Number.isSafeInteger(sampled) || sampled < minimum || signedFloor === undefined) return 'rollback';
  if (sampled >= deadline) return 'expired';
  return sampled <= signedFloor ? 'covered' : 'uncovered';
};


export const v7FixturePeerName = 'fixture.invalid';
export const v7FixtureAddress = '127.0.0.1';

export const v7CompiledRead = Object.freeze({
  operation: 'fixture.read', operationVersion: 1, method: 'GET', origin: `https://${v7FixturePeerName}` as const, path: '/v7/metric',
  mode: 'batch', fields: 'status,count', projection: 'numeric-status', maximumCalls: 1,
  authorization: 'bearer',
} as const);

export const v7CompiledStatusRead = Object.freeze({
  operation: 'fixture.status', operationVersion: 1, method: 'GET', origin: `https://${v7FixturePeerName}` as const, path: '/v7/status',
  mode: 'live', fields: 'upstreamStatus,available', projection: 'http-status', maximumCalls: 1,
  authorization: 'bearer',
} as const);

export const v7HaFixturePeerName = 'ha-z8m.test';
export const v7CompiledHaRead = Object.freeze({
  operation: 'ha.rest.status', operationVersion: 1, method: 'GET', origin: `https://${v7HaFixturePeerName}` as const, path: '/api/',
  mode: 'live', fields: 'upstreamStatus,available', projection: 'http-status', maximumCalls: 1,
  authorization: 'bearer',
} as const);

const profiles = Object.freeze({ 'fixture.read.v1': v7CompiledRead, 'fixture.status.v1': v7CompiledStatusRead, 'ha.rest.status.v1': v7CompiledHaRead });
export type V7ReadProfileId = keyof typeof profiles;
export type V7CompiledReadProfile = (typeof profiles)[V7ReadProfileId];
export const v7StatusReadProfileIdSchema = z.enum(['fixture.status.v1', 'ha.rest.status.v1']);
export const v7ReadProfileIdSchema = z.enum(['fixture.read.v1', ...v7StatusReadProfileIdSchema.options]);
export const v7IsStatusReadProfile = (id: V7ReadProfileId) => id === 'fixture.status.v1' || id === 'ha.rest.status.v1';
export const v7ReadProfile = (id: V7ReadProfileId): V7CompiledReadProfile => profiles[id];

export const v7FixturePeerSchema = z.strictObject({
  format: z.literal(7),
  address: z.ipv4(),
  port: z.int().min(1).max(65_535),
  spki: v7DigestSchema,
  ca: z.string().max(4096).regex(/^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n$/u),
});
export type V7FixturePeer = z.infer<typeof v7FixturePeerSchema>;

export const v7FixturePeerIdentitySchema = v7FixturePeerSchema.pick({ port: true, spki: true }).extend({
  name: z.literal(v7FixturePeerName), address: z.literal(v7FixtureAddress), caSha256: v7DigestSchema,
});
export const v7HaFixturePeerIdentitySchema = v7FixturePeerIdentitySchema.extend({ name: z.literal(v7HaFixturePeerName) });
export type V7FixturePeerIdentity = z.infer<typeof v7FixturePeerIdentitySchema> | z.infer<typeof v7HaFixturePeerIdentitySchema>;

const fields = { status: z.enum(['healthy', 'degraded']), count: z.int().min(0).max(10_000) };
export const v7FixtureResponseSchema = z.object(fields);
const projection = z.strictObject(fields);
export const v7StatusProjectionSchema = z.strictObject({ upstreamStatus: z.literal(200), available: z.literal(true) });

const failed = z.literal('failed');
export const v7ReadOutcomeSchema = z.union([
  z.discriminatedUnion('status', [
    z.strictObject({ status: z.literal('ok'), projection: z.union([projection, v7StatusProjectionSchema]) }),
    z.strictObject({ status: failed }),
    z.strictObject({ status: z.literal('uncertain_outcome') }),
  ]),
  z.discriminatedUnion('code', [
    z.strictObject({ status: failed, code: z.literal('upstream_auth'), upstreamStatus: z.literal([401, 403]) }),
    z.strictObject({ status: failed, code: z.literal('upstream_http'), upstreamStatus: z.int().min(100).max(599)
      .refine((value) => ![200, 401, 403].includes(value)) }),
    z.strictObject({ status: failed, code: z.literal('upstream_too_large') }),
  ]),
]);
export type V7ReadOutcome = z.infer<typeof v7ReadOutcomeSchema>;
