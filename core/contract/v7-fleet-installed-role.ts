import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7KeyPurposeSchema } from '../domain/v7-identity.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

const digest = v7DigestSchema;
const spki = v7Base64url(91);
const time = z.int().positive();
const uid = time.max(0xffff_fffe);
const uuid = uuidSchema.refine((value) => value === value.toLowerCase());
const role = z.enum(['outbound-executor', 'device-requester']);
const platform = z.enum(['macos-arm64', 'linux-x64']);
const artifact = z.strictObject({ platform, abi: z.literal('ztab-v7-fleet-role-1'), digest, counter: time });
const binding = z.discriminatedUnion('platform', [
  z.strictObject({ platform: z.literal('macos-arm64'), deviceId: z.uuid().lowercase(), uid,
    accessGroup: z.string().max(128).regex(/^[A-Za-z0-9]+\.[A-Za-z0-9.-]+$/u) }),
  z.strictObject({ platform: z.literal('linux-x64'), deviceId: digest, uid }),
]);
const custody = z.strictObject({ storage: digest, update: digest, control: digest });
const identity = z.strictObject({ tenant: uuid, installation: uuid, principal: uuid, role, binding, custody });
const key = z.strictObject({ id: z.union([digest, z.templateLiteral([uuid, '.', digest])]), kid: digest, spki });
const seat = z.strictObject({ identity, artifact, issuer: digest, epoch: time, roster: digest,
  signing: key.extend({ purpose: v7KeyPurposeSchema.extract(['agent-signing', 'executor-signing']) }),
  recipient: key.extend({ purpose: v7KeyPurposeSchema.extract(['agent-reply', 'executor-recipient']) }),
  floor: z.literal('hardware-required'), issuedAt: time, expiresAt: time });
const reservedSeat = z.strictObject({ principal: uuid, installation: uuid, uid, custody, keyFingerprints: z.array(digest).max(4) });
const signed = <K extends string, T>(kind: K, body: z.ZodType<T>) => z.strictObject({ format: z.literal(7), kind: z.literal(kind),
  body, signature: v7Base64url(64) });

export const v7FleetInstalledRole = {
  pins: z.strictObject({ identity, artifact, issuer: spki, publisher: spki, rosterOwner: spki, rosterWitness: spki,
    reserved: z.strictObject({ a1: reservedSeat, attended: reservedSeat, recovery: reservedSeat, peer: reservedSeat }) }),
  certificate: signed('fleet-role-certificate', seat),
  release: signed('fleet-role-release', z.strictObject({ tenant: uuid, installation: uuid, role, artifact })),
  installer: z.strictObject({ installation: uuid, state: z.literal('accepted'), approved: artifact, running: artifact }),
  host: z.strictObject({ identity, now: time }),
  current: signed('fleet-role-current', z.strictObject({ tenant: uuid, installation: uuid,
    nonce: digest, epoch: time, head: digest, issuedAt: time, expiresAt: time })),
  operation: z.strictObject({ role, device: uuid, commitment: digest }),
};
