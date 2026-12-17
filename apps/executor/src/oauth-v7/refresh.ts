import { createHash, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import {
  parseV7OAuthRecord, v7OAuthCheckpointMatches, v7OAuthDigestBytes, v7OAuthGenerationMatches,
  v7OAuthHeadMatches, v7OAuthMaterialHead, v7OAuthSigningBytes, v7OAuthSuccessorMatches,
  type V7OAuthCheckpoint, type V7OAuthFamilyRef, type V7OAuthGenerationAuthority, type V7OAuthHeadRef,
  type V7OAuthRecord, type V7OAuthRefreshLease, type V7OAuthResult,
} from '#core/contract/v7-oauth.ts';
import { v7DigestSchema } from '#core/contract/v7-wire.ts';
import type { V7OAuthMaterialWriter } from './material-writer.ts';

const uuid = z.uuid();
const writerSchema = z.strictObject({ executorId: uuid, signingKid: v7DigestSchema, epoch: z.int().positive() });
const headSchema = z.strictObject({
  tenantId: uuid, familyId: uuid, generationId: uuid, generationDigest: v7DigestSchema,
  revision: z.int().positive(), headDigest: v7DigestSchema, writerEpoch: z.int().positive(),
});
const leaseSchema = z.strictObject({ attemptId: uuid, head: headSchema });
const authoritySchema = z.strictObject({ checkpoint: z.instanceof(Uint8Array), latestDigest: v7DigestSchema, writer: writerSchema });
const google = z.object({ provider: z.literal('google'), issuer: z.literal('https://accounts.google.com'),
  tokenEndpoint: z.literal('https://oauth2.googleapis.com/token') });
const buffers = z.object({ access: z.unknown().optional(), refresh: z.unknown().optional() });
const token = z.instanceof(Uint8Array).refine(({ byteLength }) => byteLength > 0 && byteLength <= 8192);
const access = { access: token, validForMs: z.int().positive().max(3_600_000) };
const exchangeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('access-only'), ...access }),
  z.strictObject({ kind: z.literal('replacement'), ...access, refresh: token }),
  z.strictObject({ kind: z.literal('ambiguous') }),
  z.strictObject({ kind: z.literal('invalid-grant') }),
]);

type Binding = Pick<V7OAuthGenerationAuthority, 'clientId' | 'issuer' | 'accountSubject' | 'tokenEndpoint' | 'scopes' | 'audience'>;
type FamilyFence = {
  held(): boolean;
  release(disposition: 'keep' | 'suspend'): void;
};

export type V7GoogleRefreshOptions = {
  generation: Uint8Array;
  approved: V7OAuthGenerationAuthority;
  ownerKey: KeyObject;
  writerKey: KeyObject;
  checkpointKey: KeyObject;
  recipients: { executorKid: string; recoveryKid: string };
  writer: V7OAuthMaterialWriter;
  tryFence: (family: V7OAuthFamilyRef) => FamilyFence | undefined;
  readAuthority: (family: V7OAuthFamilyRef) => Promise<z.infer<typeof authoritySchema> | undefined>;
  readMaterial: (family: V7OAuthFamilyRef) => Promise<Uint8Array | undefined>;
  exchange: (lease: V7OAuthRefreshLease, binding: Binding, canDispatch: () => boolean) => Promise<z.infer<typeof exchangeSchema>>;
  clock: () => number | undefined;
  useAccess: (access: Uint8Array) => void;
};

const digest = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');
const publicP256 = (key: KeyObject) => key.type === 'public' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
const kid = (key: KeyObject) => digest(key.export({ type: 'spki', format: 'der' }));
const verifies = (record: V7OAuthRecord, key: KeyObject) =>
  verify('sha256', v7OAuthSigningBytes(record), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(record.signature, 'base64url'));
const materialHead = (record: Exclude<V7OAuthRecord, V7OAuthCheckpoint>) =>
  v7OAuthMaterialHead(record, digest(v7OAuthDigestBytes(record)));
const sameWriter = (a: z.infer<typeof writerSchema>, b: z.infer<typeof writerSchema>) =>
  a.executorId === b.executorId && a.signingKid === b.signingKid && a.epoch === b.epoch;
const unavailable = { ok: false, error: 'suspended' } as const;
const conflict = { ok: false, error: 'conflict' } as const;
const invalid = { ok: false, error: 'invalid' } as const;
const leaseMs = 30_000;

export const createV7GoogleRefresh = (options: V7GoogleRefreshOptions) => {
  const { ownerKey, writerKey, checkpointKey, writer, tryFence, readAuthority, readMaterial, exchange, clock, useAccess } = options;
  const root = parseV7OAuthRecord(options.generation);
  const { approved, recipients } = options;
  if (!root.ok || root.value.kind !== 'oauth-generation' || !publicP256(ownerKey) || !publicP256(writerKey) || !publicP256(checkpointKey) ||
    kid(ownerKey) !== approved.ownerKid || kid(writerKey) !== approved.writer.signingKid ||
    [approved.ownerKid, approved.writer.signingKid].includes(kid(checkpointKey)) ||
    !google.safeParse(approved).success || !v7OAuthGenerationMatches(root.value.body, approved, recipients) || !verifies(root.value, ownerKey)) return undefined;
  const generation = root.value;
  const genesis = materialHead(generation);
  const { tenantId, familyId, clientId, issuer, accountSubject, tokenEndpoint, scopes, audience } = generation.body;
  const family = { tenantId, familyId };
  const generationMatches = (head: V7OAuthHeadRef) => head.tenantId === tenantId && head.familyId === familyId &&
    head.generationId === genesis.generationId && head.generationDigest === genesis.generationDigest && head.writerEpoch === genesis.writerEpoch;

  const confirm = async (target: V7OAuthCheckpoint['body'], fence: FamilyFence, prior?: V7OAuthHeadRef) => {
    const material = await readMaterial({ ...family });
    if (!material) return undefined;
    const record = parseV7OAuthRecord(material);
    if (!record.ok || record.value.kind === 'oauth-checkpoint' || !v7OAuthHeadMatches(materialHead(record.value), target.head)) return undefined;
    if (record.value.kind === 'oauth-successor') {
      const predecessor = prior ?? { ...target.head, revision: target.head.revision - 1, headDigest: record.value.body.priorDigest };
      if (!v7OAuthSuccessorMatches(generation.body, genesis.generationDigest, predecessor, record.value.body, generation.body.writer) ||
        !verifies(record.value, writerKey)) return undefined;
    } else if (!verifies(record.value, ownerKey)) return undefined;
    const current = authoritySchema.safeParse(await readAuthority({ ...family }));
    if (!current.success || !fence.held() || !sameWriter(current.data.writer, generation.body.writer)) return undefined;
    const checkpoint = parseV7OAuthRecord(current.data.checkpoint);
    if (!checkpoint.ok || checkpoint.value.kind !== 'oauth-checkpoint' || !verifies(checkpoint.value, checkpointKey) ||
      !v7OAuthCheckpointMatches(checkpoint.value.body, target) || digest(current.data.checkpoint) !== current.data.latestDigest) return undefined;
    return current.data.latestDigest;
  };

  let lastTime = 0;
  let cache: { head: V7OAuthHeadRef; checkpoint: string; leaseUntil: number; providerUntil: number; access: Uint8Array } | undefined;
  const evict = () => {
    cache?.access.fill(0);
    cache = undefined;
  };
  const sample = () => {
    const now = clock();
    if (now === undefined || !Number.isFinite(now) || now < lastTime || now > Number.MAX_SAFE_INTEGER - leaseMs) {
      evict();
      return undefined;
    }
    lastTime = now;
    return now;
  };

  const refresh = async (candidate: V7OAuthHeadRef): Promise<V7OAuthResult<V7OAuthHeadRef>> => {
    const expected = headSchema.safeParse(candidate);
    if (!expected.success || !generationMatches(expected.data)) return invalid;
    const head = expected.data;
    const fence = tryFence({ ...family });
    if (!fence) return conflict;
    evict();
    let disposition: 'keep' | 'suspend' = 'keep';
    let exchanged: z.infer<typeof exchangeSchema> | undefined;
    let replacement: Uint8Array | undefined;
    try {
      const before = await confirm({ head, phase: { kind: 'current' } }, fence);
      const start = sample();
      if (!before || start === undefined) return unavailable;
      const until = start + leaseMs;
      disposition = 'suspend';
      const begun = await writer.begin({ ...head });
      if (!begun.ok) return unavailable;
      const lease = leaseSchema.safeParse(begun.value);
      if (!lease.success || !v7OAuthHeadMatches(lease.data.head, head)) return unavailable;
      const { attemptId } = lease.data;
      const pending = await confirm({ head, phase: { kind: 'pending', attemptId } }, fence);
      const sentAt = sample();
      if (!pending || sentAt === undefined || sentAt >= until) return unavailable;
      exchanged = await exchange({ attemptId, head: { ...head } }, { clientId, issuer, accountSubject, tokenEndpoint, scopes: [...scopes], audience }, () => {
        const dispatchAt = sample();
        return dispatchAt !== undefined && dispatchAt < until && fence.held();
      });
      const outcome = exchangeSchema.safeParse(exchanged);
      const receivedAt = sample();
      if (!fence.held()) return unavailable;
      if (!outcome.success || receivedAt === undefined || receivedAt >= until) {
        await writer.finish(lease.data, { kind: 'ambiguous' });
        return unavailable;
      }
      const { data } = outcome;
      const finish = () => {
        if (data.kind !== 'replacement') return writer.finish(lease.data, { kind: data.kind });
        replacement = Uint8Array.from(data.refresh);
        return writer.finish(lease.data, { kind: 'replacement', refresh: replacement });
      };
      const finished = await finish();
      if (!finished.ok || data.kind === 'ambiguous' || data.kind === 'invalid-grant') return unavailable;
      const next = headSchema.safeParse(finished.value);
      if (!next.success || !generationMatches(next.data) || (data.kind === 'access-only'
        ? !v7OAuthHeadMatches(next.data, head) : next.data.revision !== head.revision + 1)) return unavailable;
      const confirmed = await confirm({ head: next.data, phase: { kind: 'current' } }, fence, data.kind === 'replacement' ? head : undefined);
      const end = sample();
      if (!confirmed || confirmed === before || end === undefined || end >= until) return unavailable;
      disposition = 'keep';
      const providerUntil = sentAt + data.validForMs;
      if (end < providerUntil) {
        cache = { head: next.data, checkpoint: confirmed, leaseUntil: until, providerUntil, access: Uint8Array.from(data.access) };
      }
      return { ok: true, value: { ...next.data } };
    } catch {
      return unavailable;
    } finally {
      replacement?.fill(0);
      const owned = buffers.safeParse(exchanged);
      if (owned.success) {
        if (owned.data.access instanceof Uint8Array) owned.data.access.fill(0);
        if (owned.data.refresh instanceof Uint8Array) owned.data.refresh.fill(0);
      }
      fence.release(disposition);
    }
  };

  const consume = async (head: V7OAuthHeadRef): Promise<boolean> => {
    if (!cache || !v7OAuthHeadMatches(cache.head, head)) return false;
    const fence = tryFence({ ...family });
    if (!fence) {
      evict();
      return false;
    }
    try {
      const cached = cache;
      const checkpoint = await confirm({ head: cached.head, phase: { kind: 'current' } }, fence);
      const now = sample();
      if (cache !== cached || checkpoint !== cached.checkpoint || now === undefined || now >= cached.leaseUntil || now >= cached.providerUntil) {
        evict();
        return false;
      }
      const copy = Uint8Array.from(cached.access);
      try {
        useAccess(copy);
        return true;
      } finally {
        copy.fill(0);
      }
    } catch {
      evict();
      return false;
    } finally {
      fence.release('keep');
    }
  };

  return { refresh, consume };
};
