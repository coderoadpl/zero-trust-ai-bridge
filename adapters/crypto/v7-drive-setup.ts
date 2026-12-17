import { createHash, randomBytes, verify, type KeyObject } from 'node:crypto';

import { z } from 'zod';

import {
  v7DriveSetupApprovalBytes, v7DriveSetupCurrent, v7DriveSetupDecision, v7DriveSetupEffect, v7DriveSetupFresh, v7DriveSetupHead,
  v7DriveSetupProofBytes, v7DriveSetupResult, v7DriveSetupResultBinding, v7DriveSetupSlotProof, v7DriveSetupSlotState,
} from '#core/contract/v7-drive-setup.ts';
import { parseV7OAuthRecord, v7OAuthDigestBytes, type V7OAuthFamilyRef, type V7OAuthHeadRef, type V7OAuthResult } from '#core/contract/v7-oauth.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { approvalInvalid, uncertainOutcome, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7PublicKey, v7Verify } from './v7-credentials.ts';
import { sealV7DataKey } from './v7-hpke.ts';
import { readV7File, replaceV7Bytes, withV7Lock } from './v7-local-store.ts';

const bytes = z.instanceof(Uint8Array);
const runtime = z.strictObject({
  directory: z.string().regex(/^(?:\/(?!\.{1,2}(?:\/|$))[^/\0]+)+$/u).max(4096), generation: bytes,
  owner: v7Base64url(91), independent: v7Base64url(91),
});
const publicKid = (key: KeyObject) => createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('base64url');
const localState = z.strictObject({ slot: v7DigestSchema, state: v7DriveSetupSlotState });
const empty = { kind: 'empty' } as const;
const refusal = () => err(approvalInvalid('Drive setup decision refused'));
const uncertain = () => err(uncertainOutcome('Drive setup slot cannot confirm the outcome'));
const equal = (a: unknown, b: unknown) => v7Digest('drive-setup-equality', a) === v7Digest('drive-setup-equality', b);

type State = z.infer<typeof v7DriveSetupSlotState>;
type Reservation = Exclude<State, typeof empty>;
type Sealed = Extract<State, { kind: 'confirmed' }>['sealed'];
type Pins = z.infer<typeof v7DriveSetupCurrent>['pins'];
type Boundaries = {
  readCurrent(): unknown;
  checkpoint: {
    readCurrent(slot: string, challenge: string): Promise<unknown>;
    compareAndSwap(input: { slot: string; expected: State; next: Reservation }): Promise<unknown>;
  };
  readOAuthHead(family: V7OAuthFamilyRef): Promise<unknown>;
  refresh(head: V7OAuthHeadRef, requireCurrent: () => void, use: (access: Uint8Array) => undefined): Promise<V7OAuthResult<V7OAuthHeadRef>>;
  create(access: Uint8Array, effect: typeof v7DriveSetupEffect): z.infer<typeof v7DriveSetupResult> | undefined;
};

const sameGeneration = (pins: Pins, head: V7OAuthHeadRef) => equal(
  [pins.tenantId, pins.familyId, pins.generationId, pins.generationDigest, pins.epoch],
  [head.tenantId, head.familyId, head.generationId, head.generationDigest, head.writerEpoch],
);

export const createV7DriveSetup = (raw: unknown, ports: Boundaries) => {
  const config = runtime.safeParse(raw);
  if (!config.success) return refusal();
  const { directory, generation, owner, independent } = config.data;
  const root = parseV7OAuthRecord(generation);
  if (!root.ok || root.value.kind !== 'oauth-generation') return refusal();
  const { body } = root.value;
  const { tenantId } = body;
  const ownerKey = v7PublicKey(tenantId, 'owner-signing', owner);
  const checkpointKey = v7PublicKey(tenantId, 'owner-signing', independent);
  if (!ownerKey || !checkpointKey || !v7Verify(root.value, tenantId, 'owner-signing', owner)) return refusal();
  const generationDigest = createHash('sha256').update(v7OAuthDigestBytes(root.value)).digest('base64url');
  const ownerKid = publicKid(ownerKey.publicKey);
  const checkpointKid = publicKid(checkpointKey.publicKey);
  const { executorId, epoch, signingKid } = body.writer;
  const executorKid = body.material.recipients[0].kid;
  const slot = v7Digest('drive-setup-slot', [tenantId, body.poolId, v7DriveSetupEffect.operation]);
  const file = `drive-setup-${slot}.json`;

  const matches = (pins: Pins) => equal(
    [pins.tenantId, pins.poolId, pins.familyId, pins.generationId, pins.generationDigest, pins.config.clientId, pins.config.tokenEndpoint,
      pins.accountSubject, pins.oauthAudience, pins.owner.signingKid, pins.executor.principal, pins.executor.signingKid, pins.executor.recipientKid, pins.epoch],
    [tenantId, body.poolId, body.familyId, body.generationId, generationDigest, body.clientId, body.tokenEndpoint,
      body.accountSubject, body.audience, ownerKid, executorId, signingKid, executorKid, epoch],
  );
  if (body.ownerKid !== ownerKid || !equal(body.scopes, [v7DriveSetupEffect.scope]) ||
    new Set([ownerKid, signingKid, executorKid, body.material.recipients[1].kid, checkpointKid]).size !== 5) return refusal();

  const local = async (dir: string) => {
    const record = await readV7File(`${dir}/${file}`, localState);
    if (!record.ok) return undefined;
    if (!record.value) return empty;
    return record.value.slot === slot ? record.value.state : undefined;
  };
  const retained = async () => {
    const challenge = randomBytes(32).toString('base64url');
    const wire = bytes.parse(await ports.checkpoint.readCurrent(slot, challenge));
    const proof = parseV7Wire(v7DriveSetupSlotProof, wire);
    if (!proof.ok || proof.value.slot !== slot || proof.value.challenge !== challenge) return undefined;
    const authentic = verify('sha256', v7DriveSetupProofBytes(proof.value), { key: checkpointKey.publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(proof.value.signature, 'base64url'));
    return authentic ? proof.value.state : undefined;
  };
  const paired = async (dir: string) => {
    const remote = await retained();
    const disk = await local(dir);
    return remote && disk && equal(remote, disk) ? remote : undefined;
  };
  const advance = async (dir: string, expected: State, next: Reservation) => {
    const written = await replaceV7Bytes(dir, file, v7CanonicalBytes({ slot, state: next }), async () => {
      const current = await local(dir);
      return current && equal(current, expected) ? ok(true) : uncertain();
    });
    if (!written.ok || await ports.checkpoint.compareAndSwap({ slot, expected, next }) !== true) return false;
    const readBack = await paired(dir);
    return readBack !== undefined && equal(readBack, next);
  };

  const run = async (rawDecision: unknown): Promise<Result<Sealed, AppError>> => {
    let validated = false;
    try {
      const decision = parseV7Wire(v7DriveSetupDecision, bytes.parse(rawDecision));
      if (!decision.ok || !v7Verify(decision.value, tenantId, 'owner-signing', owner)) return refusal();
      const review = decision.value.body;
      const { pins } = review;
      if (!matches(pins)) return refusal();
      const resultKey = v7PublicKey(tenantId, 'owner-review', pins.owner.result.spki);
      if (!resultKey || publicKid(resultKey.publicKey) !== pins.owner.result.kid ||
        [ownerKid, signingKid, executorKid, body.material.recipients[1].kid, checkpointKid].includes(pins.owner.result.kid)) return refusal();
      let last = review.issuedAt;
      const requireCurrent = () => {
        const current = v7DriveSetupCurrent.parse(ports.readCurrent());
        if (current.now < last || !v7DriveSetupFresh(review, current.now) || !equal(current.pins, pins)) {
          throw new Error('Drive setup decision is no longer current');
        }
        last = current.now;
      };
      requireCurrent();
      const approval = createHash('sha256').update(v7DriveSetupApprovalBytes(review)).digest('base64url');
      validated = true;
      const locked = await withV7Lock(directory, async (dir): Promise<Result<Sealed, AppError>> => {
        const state = await paired(dir);
        if (!state || state.kind === 'pending') return uncertain();
        requireCurrent();
        if (state.kind === 'confirmed') return state.approval === approval ? ok(state.sealed) : uncertain();
        const head = v7DriveSetupHead.safeParse(await ports.readOAuthHead({ tenantId, familyId: pins.familyId }));
        if (!head.success || !sameGeneration(pins, head.data)) return refusal();
        requireCurrent();
        const pending = { kind: 'pending', approval } as const;
        if (!await advance(dir, empty, pending)) return uncertain();
        requireCurrent();
        let open = true;
        let projected: z.infer<typeof v7DriveSetupResult> | undefined;
        try {
          const refreshed = await ports.refresh(head.data, requireCurrent, (access) => {
            if (!open) throw new Error('Drive setup access is single-use');
            open = false;
            requireCurrent();
            projected = v7DriveSetupResult.parse(ports.create(access, v7DriveSetupEffect));
            return undefined;
          });
          if (!refreshed.ok || !sameGeneration(pins, v7DriveSetupHead.parse(refreshed.value)) || !projected) return uncertain();
        } finally {
          open = false;
        }
        const { info, aad } = v7DriveSetupResultBinding(slot, approval, pins.owner.result.kid);
        const clear = v7CanonicalBytes(projected);
        try {
          const sealed = await sealV7DataKey(resultKey.publicKey, info, aad, clear);
          return await advance(dir, pending, { kind: 'confirmed', approval, sealed }) ? ok(sealed) : uncertain();
        } finally {
          clear.fill(0);
        }
      });
      if (locked.ok || locked.error.code === 'approval_invalid') return locked;
      return uncertain();
    } catch {
      return validated ? uncertain() : refusal();
    }
  };
  return ok(Object.freeze({ run }));
};
