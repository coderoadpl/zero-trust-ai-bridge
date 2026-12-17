import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { err, type Result } from '../domain/result.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';

const positiveSafeInteger = z.int().positive();
const visibleAscii = z.string().min(1).max(256).refine((value) => !/[^!-~]/u.test(value));
const scopesSchema = z.array(visibleAscii).min(1).max(16).refine((scopes) => {
  let previous = '';
  for (const scope of scopes) {
    if (scope <= previous) return false;
    previous = scope;
  }
  return true;
});

const familyFields = { tenantId: uuidSchema, familyId: uuidSchema };
const generationFields = { ...familyFields, generationId: uuidSchema };
const writerSchema = z.strictObject({ executorId: uuidSchema, signingKid: v7DigestSchema, epoch: positiveSafeInteger });
const headSchema = z.strictObject({
  ...generationFields,
  generationDigest: v7DigestSchema,
  revision: positiveSafeInteger,
  headDigest: v7DigestSchema,
  writerEpoch: positiveSafeInteger,
}).refine(({ revision, generationDigest, headDigest }) => revision !== 1 || generationDigest === headDigest);

const recipientSchema = <Purpose extends 'executor-recipient' | 'recovery-recipient'>(purpose: Purpose) => z.strictObject({
  purpose: z.literal(purpose),
  kid: v7DigestSchema,
  enc: v7Base64url(65),
  wrappedKey: v7Base64url(48),
});
const materialSchema = z.strictObject({
  nonce: v7Base64url(12),
  sealedValue: v7Base64url(17, 16_400),
  recipients: z.tuple([recipientSchema('executor-recipient'), recipientSchema('recovery-recipient')]),
}).refine(({ recipients: [executor, recovery] }) => executor.kid !== recovery.kid);

const authorityFields = {
  ...generationFields,
  poolId: uuidSchema,
  provider: z.literal('google'),
  issuer: z.literal('https://accounts.google.com'),
  tokenEndpoint: z.literal('https://oauth2.googleapis.com/token'),
  clientId: visibleAscii,
  accountSubject: visibleAscii,
  scopes: scopesSchema,
  audience: v7DigestSchema,
  ownerKid: v7DigestSchema,
  writer: writerSchema,
};
const generationBody = z.strictObject({
  ...authorityFields,
  revision: z.literal(1),
  priorDigest: z.null(),
  material: materialSchema,
});
const successorBody = z.strictObject({
  ...generationFields,
  generationDigest: v7DigestSchema,
  revision: positiveSafeInteger.min(2),
  priorDigest: v7DigestSchema,
  writer: writerSchema,
  material: materialSchema,
});
const checkpointBody = z.strictObject({
  head: headSchema,
  phase: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('current') }),
    z.strictObject({ kind: z.literal('pending'), attemptId: uuidSchema }),
    z.strictObject({ kind: z.literal('suspended') }),
  ]),
});

const signedSchema = <Kind extends string, Body extends z.ZodType>(kind: Kind, body: Body) => z.strictObject({
  format: z.literal(7),
  kind: z.literal(kind),
  body,
  signature: v7Base64url(64),
});
const recordSchema = z.discriminatedUnion('kind', [
  signedSchema('oauth-generation', generationBody),
  signedSchema('oauth-successor', successorBody),
  signedSchema('oauth-checkpoint', checkpointBody),
]);

export type V7OAuthRecord = z.infer<typeof recordSchema>;
export type V7OAuthCheckpoint = Extract<V7OAuthRecord, { kind: 'oauth-checkpoint' }>;
export type V7OAuthGeneration = Extract<V7OAuthRecord, { kind: 'oauth-generation' }>;
export type V7OAuthSuccessor = Extract<V7OAuthRecord, { kind: 'oauth-successor' }>;
export type V7OAuthGenerationAuthority = Omit<V7OAuthGeneration['body'], 'revision' | 'priorDigest' | 'material'>;
export type V7OAuthHeadRef = z.infer<typeof headSchema>;
export type V7OAuthFamilyRef = Pick<V7OAuthHeadRef, 'tenantId' | 'familyId'>;
export type V7OAuthRefreshLease = { attemptId: string; head: V7OAuthHeadRef };
export type V7OAuthRefreshOutcome = { kind: 'access-only' } | { kind: 'replacement'; refresh: Uint8Array }
  | { kind: 'ambiguous' } | { kind: 'invalid-grant' };
export type V7OAuthResult<T> = Result<T, 'invalid' | 'conflict' | 'suspended'>;

type MaterialRecord = V7OAuthGeneration | V7OAuthSuccessor;
type UnsignedRecord = { [K in V7OAuthRecord['kind']]: Omit<Extract<V7OAuthRecord, { kind: K }>, 'signature'> }[V7OAuthRecord['kind']];
type MaterialIdentity<Body extends MaterialRecord['body']> = Omit<Body, 'material'> & {
  material: { recipients: [{ purpose: 'executor-recipient'; kid: string }, { purpose: 'recovery-recipient'; kid: string }] };
};
type MaterialContext = { kind: 'oauth-generation'; body: MaterialIdentity<V7OAuthGeneration['body']> }
  | { kind: 'oauth-successor'; body: MaterialIdentity<V7OAuthSuccessor['body']> };

export const parseV7OAuthRecord = (wire: Uint8Array): V7OAuthResult<V7OAuthRecord> => {
  const parsed = parseV7Wire(recordSchema, wire);
  return parsed.ok ? parsed : err('invalid');
};

export const v7OAuthSigningBytes = ({ kind, body }: UnsignedRecord) =>
  v7CanonicalBytes([v7Protocol, kind, kind === 'oauth-checkpoint' ? body.head.tenantId : body.tenantId, body]);

export const v7OAuthDigestBytes = ({ kind, body }: UnsignedRecord) => v7CanonicalBytes([v7Protocol, kind, body]);

export const v7OAuthMaterialAad = ({ kind, body: { material, ...header } }: MaterialContext) =>
  v7CanonicalBytes([v7Protocol, kind, header, material.recipients.map(({ purpose, kid }) => ({ purpose, kid }))]);

export const v7OAuthRecipientInfo = (
  { kind, body: { tenantId, familyId, generationId, revision } }: MaterialContext, kid: string,
) => v7CanonicalBytes([v7Protocol, kind, tenantId, familyId, generationId, revision, kid]);

export const v7OAuthMaterialHead = ({ kind, body }: MaterialRecord, headDigest: string): V7OAuthHeadRef => ({
  tenantId: body.tenantId,
  familyId: body.familyId,
  generationId: body.generationId,
  generationDigest: kind === 'oauth-generation' ? headDigest : body.generationDigest,
  revision: body.revision,
  headDigest,
  writerEpoch: body.writer.epoch,
});

export const v7OAuthHeadMatches = (a: V7OAuthHeadRef, b: V7OAuthHeadRef) =>
  a.tenantId === b.tenantId && a.familyId === b.familyId && a.generationId === b.generationId &&
  a.generationDigest === b.generationDigest && a.revision === b.revision &&
  a.headDigest === b.headDigest && a.writerEpoch === b.writerEpoch;

export const v7OAuthCheckpointMatches = (a: V7OAuthCheckpoint['body'], b: V7OAuthCheckpoint['body']) =>
  v7OAuthHeadMatches(a.head, b.head) && (a.phase.kind === 'pending'
    ? b.phase.kind === 'pending' && a.phase.attemptId === b.phase.attemptId
    : a.phase.kind === b.phase.kind);

const writerMatches = (a: z.infer<typeof writerSchema>, b: z.infer<typeof writerSchema>) =>
  a.executorId === b.executorId && a.signingKid === b.signingKid && a.epoch === b.epoch;

export const v7OAuthGenerationMatches = (
  { tenantId, poolId, familyId, generationId, clientId, accountSubject, scopes, audience, ownerKid, writer, material }: V7OAuthGeneration['body'],
  authority: V7OAuthGenerationAuthority,
  recipients: { executorKid: string; recoveryKid: string },
) => tenantId === authority.tenantId && poolId === authority.poolId && familyId === authority.familyId &&
  generationId === authority.generationId && clientId === authority.clientId && accountSubject === authority.accountSubject &&
  audience === authority.audience && ownerKid === authority.ownerKid && writerMatches(writer, authority.writer) &&
  scopes.length === authority.scopes.length && scopes.every((scope, index) => scope === authority.scopes[index]) &&
  material.recipients[0].kid === recipients.executorKid && material.recipients[1].kid === recipients.recoveryKid;

export const v7OAuthSuccessorMatches = (
  generation: V7OAuthGeneration['body'], generationDigest: string, head: V7OAuthHeadRef,
  successor: V7OAuthSuccessor['body'], currentWriter: z.infer<typeof writerSchema>,
) => head.tenantId === generation.tenantId && head.familyId === generation.familyId && head.generationId === generation.generationId &&
  head.generationDigest === generationDigest && head.writerEpoch === generation.writer.epoch &&
  successor.tenantId === head.tenantId && successor.familyId === head.familyId && successor.generationId === head.generationId &&
  successor.generationDigest === head.generationDigest && head.revision < Number.MAX_SAFE_INTEGER &&
  successor.revision === head.revision + 1 && successor.priorDigest === head.headDigest &&
  writerMatches(generation.writer, currentWriter) && writerMatches(successor.writer, currentWriter) &&
  successor.material.recipients[0].kid === generation.material.recipients[0].kid &&
  successor.material.recipients[1].kid === generation.material.recipients[1].kid;
