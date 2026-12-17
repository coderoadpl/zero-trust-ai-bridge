import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

const digest = v7DigestSchema;
const time = z.int().positive();
const spki = v7Base64url(91);
const scope = z.strictObject({ installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema });
const executor = z.strictObject({ id: uuidSchema, signing: spki, recipient: spki, writer: spki,
  epoch: z.int().positive().max(Number.MAX_SAFE_INTEGER - 1) });
const device = z.strictObject({ id: uuidSchema, credential: uuidSchema, signing: spki, audience: spki,
  namespace: uuidSchema, assurance: z.enum(['software-fixture', 'hardware-required']) });
const distinct = (...values: string[]) => new Set(values).size === values.length;
const issuance = z.strictObject({ scope, owner: spki, executor, issuedAt: time, expiresAt: time, devices: z.tuple([device, device]) })
  .refine(({ owner, executor: seat, devices: [a, b], issuedAt, expiresAt }) =>
    expiresAt > issuedAt && distinct(seat.id, a.id, b.id) && distinct(a.credential, b.credential) && distinct(a.namespace, b.namespace) &&
    distinct(owner, seat.signing, seat.recipient, seat.writer, a.signing, a.audience, b.signing, b.audience));
const signature = v7Base64url(64);
const signed = { format: z.literal(7), kind: z.literal('fleet-roster'), signature };
const genesis = z.strictObject({ ...signed, body: z.strictObject({ version: z.literal(1), revision: z.literal(1), previous: z.null(),
  issuance, possession: z.tuple([signature, signature]), grants: z.tuple([digest, digest]).refine(([a, b]) => a !== b) }) });
const successor = z.strictObject({ ...signed, body: z.strictObject({ version: z.literal(1), revision: z.literal(2),
  previous: digest, carriedGrant: digest }) });
export const v7FleetRosterHistorySchema = z.strictObject({ issued: genesis, successor: successor.optional() });
