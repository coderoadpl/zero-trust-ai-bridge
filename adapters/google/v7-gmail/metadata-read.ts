import { createHash, createPublicKey, verify } from 'node:crypto';

import { z } from 'zod';

import { parseV7OAuthRecord, v7OAuthDigestBytes, v7OAuthHeadMatches, v7OAuthSigningBytes, type V7OAuthHeadRef } from '#core/contract/v7-oauth.ts';
import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';
import { approvalInvalid } from '#core/domain/errors.ts';
import { err, ok } from '#core/domain/result.ts';

const scope = 'https://www.googleapis.com/auth/gmail.metadata';
const boundedId = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/u);
const identity = z.strictObject({ clientId: z.string().min(1).max(256), accountSubject: z.string().min(1).max(256),
  audience: v7DigestSchema, scopes: z.tuple([z.literal(scope)]) });
const generation = z.strictObject({ tenantId: z.uuid(), familyId: z.uuid(), generationId: z.uuid(), generationDigest: v7DigestSchema,
  writerEpoch: z.int().positive() });
const head = generation.extend({ revision: z.int().positive(), headDigest: v7DigestSchema })
  .refine(({ revision, generationDigest, headDigest }) => revision !== 1 || generationDigest === headDigest);
const pins = z.strictObject({ plane: z.literal('synthetic'), identity, generation, owner: v7Base64url(91), destination: v7DigestSchema });
const grantBody = pins.omit({ owner: true }).extend({ kind: z.literal('gmail-metadata-read'), approvalId: z.uuid(), messageId: boundedId,
  labelId: boundedId, issuedAt: z.int().nonnegative(), expiresAt: z.int().positive() });
const grant = z.strictObject({ body: grantBody, signature: v7Base64url(64) });
const live = z.strictObject({ state: z.literal('active'), head, identity, destination: v7DigestSchema, now: z.int().nonnegative() });
const spend = z.strictObject({ approvalId: z.uuid(), digest: v7DigestSchema });
const response = z.strictObject({ id: boundedId, labelIds: z.array(boundedId).max(128) });
const bytes = z.instanceof(Uint8Array);
const refused = () => err(approvalInvalid('Gmail metadata read refused'));
const digest = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');
const fingerprint = (value: unknown) => digest(v7CanonicalBytes(value));
const signatureOptions = { dsaEncoding: 'ieee-p1363' } as const;
const sameGeneration = (current: V7OAuthHeadRef, pinned: z.infer<typeof generation>) =>
  current.tenantId === pinned.tenantId && current.familyId === pinned.familyId && current.generationId === pinned.generationId &&
  current.generationDigest === pinned.generationDigest && current.writerEpoch === pinned.writerEpoch;

type Spend = z.infer<typeof spend>;
type Request = Readonly<{ destination: string; method: 'GET'; target: string }>;
type Dispatch = (current: unknown, get: (request: Request) => unknown) => void;
type Ports = {
  readCurrent(): Promise<unknown>;
  reserveOnce(value: Readonly<Spend>): Promise<unknown>;
  readSpend(approvalId: string): Promise<unknown>;
  withCurrentAccess(expected: Readonly<V7OAuthHeadRef>, dispatch: Dispatch): Promise<unknown>;
};

export const createV7GmailMetadataRead = (rawPins: unknown, rawGeneration: unknown, ports: Ports) => {
  try {
    const pinned = pins.parse(rawPins);
    const record = parseV7OAuthRecord(bytes.parse(rawGeneration));
    if (!record.ok || record.value.kind !== 'oauth-generation') return refused();
    const { tenantId, familyId, generationId, writer, clientId, accountSubject, audience, scopes, ownerKid } = record.value.body;
    const generationDigest = digest(v7OAuthDigestBytes(record.value));
    const ownerDer = Buffer.from(pinned.owner, 'base64url');
    const key = createPublicKey({ key: ownerDer, format: 'der', type: 'spki' });
    if (fingerprint({ tenantId, familyId, generationId, generationDigest, writerEpoch: writer.epoch }) !== fingerprint(pinned.generation) ||
      fingerprint({ clientId, accountSubject, audience, scopes }) !== fingerprint(pinned.identity) || ownerKid !== digest(ownerDer) ||
      key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' || !verify('sha256', v7OAuthSigningBytes(record.value),
        { key, ...signatureOptions }, Buffer.from(record.value.signature, 'base64url'))) return refused();

    const matches = (current: unknown, body: z.infer<typeof grantBody>, earliest: number) => {
      const checked = live.parse(current);
      if (checked.now < earliest || checked.now >= body.expiresAt || checked.destination !== pinned.destination ||
        fingerprint(checked.identity) !== fingerprint(pinned.identity) || !sameGeneration(checked.head, pinned.generation)) throw new Error('Stale Gmail authority');
      return checked;
    };
    const run = async (wire: unknown) => {
      try {
        const approved = parseV7Canonical(grant, bytes.parse(wire), 4096);
        if (!approved.ok) return refused();
        const { body, signature } = approved.value;
        const payload = v7CanonicalBytes([v7Protocol, 'gmail-metadata-approval', body]);
        if (body.destination !== pinned.destination || fingerprint(body.generation) !== fingerprint(pinned.generation) ||
          fingerprint(body.identity) !== fingerprint(pinned.identity) || body.expiresAt <= body.issuedAt ||
          body.expiresAt - body.issuedAt > 30_000 || !verify('sha256', payload, { key, ...signatureOptions }, Buffer.from(signature, 'base64url'))) return refused();
        const initial = matches(await ports.readCurrent(), body, body.issuedAt);
        const reservation = Object.freeze({ approvalId: body.approvalId, digest: digest(payload) });
        if (await ports.reserveOnce(reservation) !== true ||
          fingerprint(spend.parse(await ports.readSpend(body.approvalId))) !== fingerprint(reservation)) return refused();
        const before = matches(await ports.readCurrent(), body, initial.now);
        if (!v7OAuthHeadMatches(before.head, initial.head)) return refused();
        let attempted = false;
        let accepted: z.infer<typeof live> | undefined;
        let closed = false;
        try {
          const completed = await ports.withCurrentAccess(Object.freeze(before.head), (current, get) => {
            if (closed) return;
            if (attempted) {
              accepted = undefined;
              return;
            }
            attempted = true;
            const atDispatch = matches(current, body, before.now);
            if (!v7OAuthHeadMatches(atDispatch.head, before.head) && atDispatch.head.revision !== before.head.revision + 1) return;
            const target = `/gmail/v1/users/me/messages/${body.messageId}?format=metadata&fields=id,labelIds`;
            const raw = get(Object.freeze({ destination: pinned.destination, method: 'GET', target }));
            const metadata = parseV7Canonical(response, bytes.parse(raw), 16_384);
            if (metadata.ok && metadata.value.id === body.messageId && metadata.value.labelIds.includes(body.labelId)) accepted = atDispatch;
          });
          if (completed !== true || !accepted) return refused();
        } finally {
          closed = true;
        }
        const after = matches(await ports.readCurrent(), body, accepted.now);
        return v7OAuthHeadMatches(after.head, accepted.head) ? ok({ status: 'validated' as const }) : refused();
      } catch {
        return refused();
      }
    };
    return ok(Object.freeze({ run }));
  } catch {
    return refused();
  }
};
