import { createHash, randomBytes, verify, type KeyObject } from 'node:crypto';
import { join } from 'node:path';

import { z } from 'zod';

import {
  v7DrivePreviewBinding, v7DrivePreviewEffect, v7DrivePreviewGrant, v7DrivePreviewMetadata, v7DrivePreviewProof,
  v7DrivePreviewProofBytes, v7DrivePreviewReview, v7DrivePreviewSigningBytes, v7DrivePreviewSpend, v7DriveSelection, v7DriveUseGrant,
} from '#core/contract/v7-drive-preview.ts';
import {
  v7DriveSetupApprovalBytes, v7DriveSetupCurrent, v7DriveSetupDecision, v7DriveSetupEffect, v7DriveSetupFresh, v7DriveSetupHead,
  v7DriveSetupProofBytes, v7DriveSetupResult, v7DriveSetupResultBinding, v7DriveSetupSlotProof,
} from '#core/contract/v7-drive-setup.ts';
import { parseV7OAuthRecord, v7OAuthDigestBytes, v7OAuthHeadMatches, v7OAuthMaterialHead,
  type V7OAuthFamilyRef, type V7OAuthHeadRef, type V7OAuthResult } from '#core/contract/v7-oauth.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { approvalInvalid, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7PublicKey, v7SignedDigest, v7Verify } from './v7-credentials.ts';
import { sealV7DataKey } from './v7-hpke.ts';
import { readV7File, replaceV7Bytes, withV7Lock } from './v7-local-store.ts';

const bytes = z.instanceof(Uint8Array);
const time = z.int().positive();
const spki = v7Base64url(91);
const config = z.strictObject({
  directory: z.string().regex(/^(?:\/(?!\.{1,2}(?:\/|$))[^/\0]+)+$/u).max(4096), generation: bytes, setupDecision: bytes,
  owner: spki, executor: spki, setupIndependent: spki, budgetIndependent: spki,
});
const selectionRequest = z.strictObject({ expiresAt: time });
const useRequest = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('preview'), selection: bytes, grant: bytes }),
  z.strictObject({ mode: z.literal('validate'), selection: bytes, grant: bytes, review: bytes }),
]);
const localState = z.strictObject({ slot: v7DigestSchema, state: v7DrivePreviewSpend });
const empty = { stage: 'empty' } as const;
const refusal = () => err(approvalInvalid('Drive preview or use validation refused'));
const refuse = () => { throw new Error('Drive authority or state invalid'); };
const hash = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');
const kid = (key: KeyObject) => hash(key.export({ type: 'spki', format: 'der' }));
const equal = (a: unknown, b: unknown) => v7Digest('drive-preview-equality', a) === v7Digest('drive-preview-equality', b);
const challenge = () => randomBytes(32).toString('base64url');
const authentic = (key: KeyObject, payload: Uint8Array, signature: string) => verify('sha256', payload,
  { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
const parse = <T>(schema: z.ZodType<T>, wire: unknown) => {
  const parsed = parseV7Wire(schema, bytes.parse(wire));
  if (!parsed.ok) return refuse();
  return parsed.value;
};

function insist(condition: unknown): asserts condition {
  if (!condition) refuse();
}

type State = z.infer<typeof v7DrivePreviewSpend>;
type Spent = Exclude<State, typeof empty>;
type Selection = z.infer<typeof v7DriveSelection>;
type Review = z.infer<typeof v7DrivePreviewReview>;
type Effect = ReturnType<typeof v7DrivePreviewEffect>;
type Open = (binding: ReturnType<typeof v7DriveSetupResultBinding>, sealed: Awaited<ReturnType<typeof sealV7DataKey>>) => Promise<unknown>;
type Sign = (payload: Uint8Array) => Promise<unknown>;
type Output = { kind: 'owner-preview'; sealed: Awaited<ReturnType<typeof sealV7DataKey>> } | { kind: 'validated' };
type Ports = {
  readCurrent(): unknown;
  readSetup(slot: string, nonce: string): Promise<unknown>;
  ownerSelection: { open: Open; approve: Sign };
  checkpoint: {
    readCurrent(slot: string, nonce: string): Promise<unknown>;
    compareAndSwap(input: { slot: string; expected: State; next: Spent }): Promise<unknown>;
  };
  readOAuthHead(family: V7OAuthFamilyRef): Promise<unknown>;
  refresh(head: V7OAuthHeadRef, requireCurrent: () => void, confirmReservation: () => Promise<void>,
    use: (access: Uint8Array) => undefined): Promise<V7OAuthResult<V7OAuthHeadRef>>;
  get(access: Uint8Array, effect: Effect): Uint8Array | undefined;
  signPreview: Sign;
};

export const createV7DrivePreview = (raw: unknown, ports: Ports) => {
  try {
    const { directory, generation, setupDecision, owner, executor, setupIndependent, budgetIndependent } = config.parse(raw);
    const root = parseV7OAuthRecord(generation);
    insist(root.ok && root.value.kind === 'oauth-generation');
    const { body } = root.value;
    const { tenantId, familyId, writer } = body;
    const head = v7OAuthMaterialHead(root.value, hash(v7OAuthDigestBytes(root.value)));
    const family = Object.freeze({ tenantId, familyId });
    const setup = parse(v7DriveSetupDecision, setupDecision);
    const { pins } = setup.body;
    const setupKey = v7PublicKey(tenantId, 'owner-signing', setupIndependent);
    const budgetKey = v7PublicKey(tenantId, 'owner-signing', budgetIndependent);
    const executorKey = v7PublicKey(tenantId, 'executor-signing', executor);
    const audience = v7PublicKey(tenantId, 'owner-review', pins.owner.result.spki);
    insist(setupKey && budgetKey && executorKey && audience);
    insist(v7Verify(root.value, tenantId, 'owner-signing', owner) && v7Verify(setup, tenantId, 'owner-signing', owner));
    insist(equal([tenantId, familyId, head.generationId, head.generationDigest, body.poolId, writer.epoch, body.audience, body.clientId,
      body.tokenEndpoint, body.accountSubject, body.ownerKid, writer.executorId, writer.signingKid, body.material.recipients[0].kid,
      [v7DriveSetupEffect.scope], body.ownerKid, writer.signingKid, pins.owner.result.kid],
    [pins.tenantId, pins.familyId, pins.generationId, pins.generationDigest, pins.poolId, pins.epoch, pins.oauthAudience, pins.config.clientId,
      pins.config.tokenEndpoint, pins.accountSubject, pins.owner.signingKid, pins.executor.principal, pins.executor.signingKid,
      pins.executor.recipientKid, body.scopes, hash(Buffer.from(owner, 'base64url')), kid(executorKey.publicKey), kid(audience.publicKey)]));
    insist(new Set([body.ownerKid, writer.signingKid, pins.owner.result.kid, ...body.material.recipients.map((recipient) => recipient.kid),
      kid(setupKey.publicKey), kid(budgetKey.publicKey)]).size === 7);
    const approval = hash(v7DriveSetupApprovalBytes(setup.body));
    const setupSlot = v7Digest('drive-setup-slot', [tenantId, body.poolId, v7DriveSetupEffect.operation]);
    const slot = v7Digest('drive-preview-budget', setupSlot);
    const file = `drive-preview-${slot}.json`;

    const currentTime = (floor: number) => {
      const current = v7DriveSetupCurrent.parse(ports.readCurrent());
      insist(current.now >= floor && equal(current.pins, pins));
      return current.now;
    };
    const confirmedSource = async () => {
      const nonce = challenge();
      const proof = parse(v7DriveSetupSlotProof, await ports.readSetup(setupSlot, nonce));
      insist(proof.slot === setupSlot && proof.challenge === nonce &&
        authentic(setupKey.publicKey, v7DriveSetupProofBytes(proof), proof.signature));
      insist(proof.state.kind === 'confirmed' && proof.state.approval === approval);
      return { digest: v7Digest('drive-preview-source', [setupSlot, proof.state]), sealed: proof.state.sealed };
    };
    const fresh = ({ issuedAt, expiresAt }: { issuedAt: number; expiresAt: number }, now: number) =>
      v7DriveSetupFresh({ ...setup.body, issuedAt, expiresAt }, now);
    const readLocal = async (dir: string) => {
      const disk = await readV7File(join(dir, file), localState);
      insist(disk.ok);
      if (!disk.value) return empty;
      insist(disk.value.slot === slot);
      return disk.value.state;
    };
    const paired = async (dir: string) => {
      const nonce = challenge();
      const proof = parse(v7DrivePreviewProof, await ports.checkpoint.readCurrent(slot, nonce));
      insist(proof.slot === slot && proof.challenge === nonce &&
        authentic(budgetKey.publicKey, v7DrivePreviewProofBytes(proof), proof.signature));
      insist(equal(proof.state, await readLocal(dir)));
      return proof.state;
    };
    const reserve = async (dir: string, expected: State, next: Spent) => {
      const wrote = await replaceV7Bytes(dir, file, v7CanonicalBytes({ slot, state: next }), async () =>
        equal(await readLocal(dir), expected) ? ok(true) : refusal());
      insist(wrote.ok && await ports.checkpoint.compareAndSwap({ slot, expected: v7DrivePreviewSpend.parse(expected),
        next: { ...next } }) === true && equal(await paired(dir), next));
    };
    const select = async (rawRequest: unknown) => {
      let clear: Uint8Array | undefined;
      try {
        const { expiresAt } = selectionRequest.parse(rawRequest);
        const issuedAt = currentTime(setup.body.issuedAt);
        const window = { issuedAt, expiresAt };
        insist(fresh(window, issuedAt));
        const source = await confirmedSource();
        clear = bytes.parse(await ports.ownerSelection.open(v7DriveSetupResultBinding(setupSlot, approval, pins.owner.result.kid), source.sealed));
        const { id } = parse(v7DriveSetupResult, clear);
        clear.fill(0);
        const body: Selection['body'] = { ...window, pins, scope: v7DriveSetupEffect.scope, source: source.digest, fileId: id };
        const kind = 'drive-file-selection';
        const signature = await ports.ownerSelection.approve(v7DrivePreviewSigningBytes(kind, tenantId, body));
        const selection = v7DriveSelection.parse({ format: 7, kind, body, signature });
        insist(v7Verify(selection, tenantId, 'owner-signing', owner));
        const locked = await withV7Lock(directory, async (dir) => {
          insist((await confirmedSource()).digest === source.digest);
          insist((await paired(dir)).stage === 'empty');
          const clock = currentTime(issuedAt);
          insist(clock < expiresAt);
          await reserve(dir, empty, { stage: 'selected', selection: v7SignedDigest(selection), clock });
          return ok(clock);
        });
        insist(locked.ok && currentTime(locked.value) < expiresAt);
        return ok(v7CanonicalBytes(selection));
      } catch {
        return refusal();
      } finally {
        clear?.fill(0);
      }
    };
    const currentHead = async () => {
      const live = v7DriveSetupHead.parse(await ports.readOAuthHead(family));
      insist(equal([live.tenantId, live.familyId, live.generationId, live.generationDigest, live.writerEpoch],
        [head.tenantId, head.familyId, head.generationId, head.generationDigest, head.writerEpoch]));
      return live;
    };
    const observe = (effect: Effect, access: Uint8Array) => {
      const wire = bytes.parse(ports.get(access, effect));
      try {
        insist(wire.byteLength <= 1024);
        const rawMetadata: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(wire));
        const metadata = v7DrivePreviewMetadata.parse(rawMetadata);
        insist(metadata.id === effect.fileId);
        return v7Digest('drive-preview-state', metadata);
      } finally {
        wire.fill(0);
      }
    };

    const run = async (rawRequest: unknown): Promise<Result<Output, AppError>> => {
      try {
        const request = useRequest.parse(rawRequest);
        const selected = parse(v7DriveSelection, request.selection);
        const selection = v7SignedDigest(selected);
        const effect = v7DrivePreviewEffect(selected.body.fileId);
        const effectDigest = v7Digest('drive-preview-effect', effect);
        const grant = request.mode === 'preview' ? parse(v7DrivePreviewGrant, request.grant) : parse(v7DriveUseGrant, request.grant);
        const deadline = Math.min(selected.body.expiresAt, grant.body.expiresAt);
        let last = Math.max(selected.body.issuedAt, grant.body.issuedAt, setup.body.issuedAt);
        const requireCurrent = () => {
          last = currentTime(last);
          insist(last < deadline);
        };
        insist(v7Verify(selected, tenantId, 'owner-signing', owner) && equal(selected.body.pins, pins) &&
          v7Verify(grant, tenantId, 'owner-signing', owner) && grant.body.selection === selection && grant.body.effect === effectDigest &&
          fresh(selected.body, last) && fresh(grant.body, last));
        let review: Review | undefined;
        if (request.mode === 'validate') {
          review = parse(v7DrivePreviewReview, request.review);
          insist(grant.kind === 'drive-use-grant' && grant.body.preview === v7SignedDigest(review) &&
            v7Verify(review, tenantId, 'executor-signing', executor) && review.body.selection === selection &&
            review.body.effect === effectDigest && deadline <= review.body.expiresAt);
        }
        requireCurrent();
        const verifySource = async () => { insist((await confirmedSource()).digest === selected.body.source); };
        const locked = await withV7Lock(directory, async (dir): Promise<Result<Output, AppError>> => {
          await verifySource();
          const previous = await paired(dir);
          const reservation = v7SignedDigest(grant);
          if (review) {
            insist(previous.stage === 'preview' && previous.selection === selection && previous.reservation === review.body.reservation);
          } else {
            insist(previous.stage === 'selected' && previous.selection === selection);
          }
          last = Math.max(last, previous.clock);
          const prior = await currentHead();
          requireCurrent();
          const next: Spent = { stage: review ? 'used' : 'preview', selection, reservation, clock: last };
          await reserve(dir, previous, next);
          requireCurrent();
          let active = true;
          let armed = false;
          let observed: string | undefined;
          let refreshed;
          try {
            refreshed = await ports.refresh(prior, requireCurrent, async () => {
              await verifySource();
              insist(equal(await paired(dir), next));
              requireCurrent();
              armed = true;
            }, (access) => {
              insist(active && armed);
              active = false;
              requireCurrent();
              observed = observe(effect, access);
              return undefined;
            });
          } finally {
            active = false;
          }
          insist(refreshed.ok && observed);
          const committed = v7DriveSetupHead.parse(refreshed.value);
          const requireRelease = async () => {
            await verifySource();
            insist(equal(await paired(dir), next) && v7OAuthHeadMatches(await currentHead(), committed));
            requireCurrent();
          };
          if (review) {
            insist(observed === review.body.state);
            await requireRelease();
            return ok({ kind: 'validated' });
          }
          const kind = 'drive-preview-review';
          const result: Review['body'] = { selection, effect: effectDigest, state: observed, reservation, expiresAt: deadline, rereadLimit: 1 };
          const signed = v7DrivePreviewReview.parse({ format: 7, kind, body: result,
            signature: await ports.signPreview(v7DrivePreviewSigningBytes(kind, tenantId, result)) });
          insist(v7Verify(signed, tenantId, 'executor-signing', executor));
          const clear = v7CanonicalBytes(signed);
          try {
            const { info, aad } = v7DrivePreviewBinding(pins.owner.result.kid, selection);
            const sealed = await sealV7DataKey(audience.publicKey, info, aad, clear);
            await requireRelease();
            return ok({ kind: 'owner-preview', sealed });
          } finally {
            clear.fill(0);
          }
        });
        requireCurrent();
        return locked.ok ? locked : refusal();
      } catch {
        return refusal();
      }
    };
    return ok(Object.freeze({ select, run }));
  } catch {
    return refusal();
  }
};
