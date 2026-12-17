import { createHash, createPublicKey, verify } from 'node:crypto';

import { z } from 'zod';

import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';
import { validation } from '#core/domain/errors.ts';
import { err, ok } from '#core/domain/result.ts';

const scope = 'https://www.googleapis.com/auth/gmail.metadata';
const subject = z.strictObject({ runId: z.uuid(), commit: z.string().regex(/^[a-f0-9]{40}$/u), generation: v7DigestSchema,
  destination: v7DigestSchema, scope: z.literal(scope) });
const head = z.strictObject({ sequence: z.int().nonnegative().max(Number.MAX_SAFE_INTEGER - 4), observedAt: z.int().nonnegative(), digest: v7DigestSchema });
const notQualified = z.literal('not qualified');
const limitations = z.strictObject({ googleNetwork: notQualified, googleOAuth: notQualified, actualScopeClassification: notQualified,
  verification: notQualified, casaApplicability: notQualified, casaResult: notQualified, testUserExpiry: notQualified, reconsent: notQualified,
  ownerRelease: notQualified });
const unqualified = limitations.parse({ googleNetwork: 'not qualified', googleOAuth: 'not qualified', actualScopeClassification: 'not qualified',
  verification: 'not qualified', casaApplicability: 'not qualified', casaResult: 'not qualified', testUserExpiry: 'not qualified',
  reconsent: 'not qualified', ownerRelease: 'not qualified' });
const approval = z.strictObject({ step: z.literal('separate-approval'), ownerSigned: z.literal(true), independentAccountPin: z.literal(true),
  separateDesktopCustodyAndCheckpoint: z.literal(true) });
const read = z.strictObject({ step: z.literal('exact-read'), intendedRequests: z.literal(1), wrongPeerRequests: z.literal(0),
  fields: z.literal('id,labelIds'), format: z.literal('metadata'), statusOnly: z.literal(true) });
const refusals = z.strictObject({ step: z.literal('refusals-and-restart'), replayRequests: z.literal(0), ungrantedRequests: z.literal(0),
  staleOrForeignRequests: z.literal(0), wrongPeerConnections: z.literal(1), wrongPeerRequests: z.literal(0),
  membershipRaceRequests: z.literal(1), membershipRaceReleased: z.literal(false) });
const restore = z.strictObject({ step: z.literal('isolated-restore'), isolatedCheckpoint: z.literal(true), replayOrStaleArchiveRequests: z.literal(0),
  freshApprovalRequests: z.literal(1), callbackLeaks: z.literal(0), refreshLeaks: z.literal(0), resultLeaks: z.literal(0), restoreLeaks: z.literal(0) });
const observation = z.discriminatedUnion('step', [approval, read, refusals, restore]);
const signedBody = z.strictObject({ domain: z.literal('ztab/v7/gmail-release-evidence/synthetic'), subject,
  sequence: z.int().positive(), observedAt: z.int().positive(), previous: v7DigestSchema, observation, limitations });
const packet = z.strictObject({ body: signedBody, signature: v7Base64url(64) });
const bundle = z.tuple([packet, packet, packet, packet]);
const witness = v7Base64url(44);
const workshop = z.strictObject({ subject, previous: head });
const pins = workshop.extend({ bundleDigest: v7DigestSchema, now: z.int().positive(), maxAgeMs: z.int().positive().max(86_400_000),
  witnesses: z.tuple([witness, witness, witness, witness]) });
const timed = <S extends z.ZodType>(sample: S) => z.strictObject({ observedAt: z.int().positive(), observation: sample });
const rehearsal = z.tuple([timed(approval), timed(read), timed(refusals), timed(restore)]);
const steps = ['separate-approval', 'exact-read', 'refusals-and-restart', 'isolated-restore'] as const;
const domain = 'ztab/v7/gmail-release-evidence/synthetic';
const signingBytes = (body: z.infer<typeof signedBody>) => v7CanonicalBytes([v7Protocol, domain, body]);
const digest = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');
const fingerprint = (value: unknown) => digest(v7CanonicalBytes(value));
const maximum = 16_384;
const refused = () => err(validation('Synthetic Gmail release evidence refused'));

export const produceV7GmailRehearsal = (input: unknown, rawObservations: unknown,
  sign: (step: typeof steps[number], bytes: Uint8Array) => unknown) => {
  try {
    const { subject, previous } = workshop.parse(input);
    let last = previous;
    const packets = rehearsal.parse(rawObservations).map(({ observedAt, observation }) => {
      if (observedAt <= last.observedAt) throw new Error('Non-monotone Gmail rehearsal');
      const body = signedBody.parse({ domain, subject, sequence: last.sequence + 1, observedAt, previous: last.digest, observation, limitations: unqualified });
      const signed = packet.parse({ body, signature: sign(observation.step, signingBytes(body)) });
      last = { sequence: body.sequence, observedAt, digest: fingerprint(signed) };
      return signed;
    });
    const wire = v7CanonicalBytes(packets);
    return ok({ wire, digest: digest(wire) });
  } catch {
    return refused();
  }
};

export const validateV7GmailRehearsal = (wire: Uint8Array, input: unknown) => {
  try {
    const expected = pins.parse(input);
    if (wire.byteLength > maximum || digest(wire) !== expected.bundleDigest || new Set(expected.witnesses).size !== steps.length) return refused();
    const keys = expected.witnesses.map((spki) => {
      const der = Buffer.from(spki, 'base64url');
      const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
      if (key.asymmetricKeyType !== 'ed25519' || !der.equals(key.export({ type: 'spki', format: 'der' }))) throw new Error('Unexpected witness key');
      return key;
    });
    const parsed = parseV7Canonical(bundle, wire, maximum);
    if (!parsed.ok) return refused();
    let last = expected.previous;
    const expectedSubject = fingerprint(expected.subject);
    for (const [index, signed] of parsed.value.entries()) {
      const { body, signature } = signed;
      const key = keys[index];
      if (!key || body.observation.step !== steps[index] || fingerprint(body.subject) !== expectedSubject ||
        body.previous !== last.digest || body.sequence !== last.sequence + 1 || body.observedAt <= last.observedAt ||
        body.observedAt > expected.now || expected.now - body.observedAt > expected.maxAgeMs ||
        !verify(null, signingBytes(body), key, Buffer.from(signature, 'base64url'))) return refused();
      last = { sequence: body.sequence, observedAt: body.observedAt, digest: fingerprint(signed) };
    }
    return ok({ status: 'synthetic-only' as const, next: last, limitations: { ...unqualified } });
  } catch {
    return refused();
  }
};
