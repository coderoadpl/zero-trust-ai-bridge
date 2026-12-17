import { join, resolve } from 'node:path';

import type { z } from 'zod';

import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7ApprovalAuthority, v7ApprovalConflict, v7ApprovalCurrent, v7ApprovalEffectDigest, v7ApprovalExpired, v7ApprovalInvalid, v7Nonce, verifyV7ApprovalBinding } from '#adapters/crypto/v7-approval.ts';
import { v7PrivateKey, v7PublicKey } from '#adapters/crypto/v7-credentials.ts';
import { v7Refused } from '#adapters/crypto/v7-enrollment.ts';
import { publishV7Bytes, readV7File, requireV7File, withV7Lock, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { v7ObjectId } from '#adapters/crypto/v7-object-id.ts';
import { verifyV7OwnerPolicy } from '#adapters/crypto/v7-policy.ts';
import { v7ApprovalChallengeSchema, v7OwnerReviewPinSchema, v7ReviewMs } from '#core/contract/v7-approval.ts';
import { v7OwnerFixtureSchema, type V7OwnerArgs } from '#core/contract/v7-enrollment.ts';
import { v7MailRecordSchema } from '#core/contract/v7-mailbox.ts';
import { v7CanonicalBytes, v7ConsoleStatus } from '#core/contract/v7-wire.ts';

const reviewFile = 'approval-review.json';
type ReviewArgs = Extract<V7OwnerArgs, ['review-open' | 'review' | 'review-decide', ...unknown[]]>;

type ReviewPin = z.infer<typeof v7OwnerReviewPinSchema>;
const publishReview = async (directory: string, pin: Omit<ReviewPin, 'pending'>, pending: NonNullable<ReviewPin['pending']>,
  attempt: 'initial' | 'recovery') => {
  const result = await publishV7Bytes(pending.path, v7CanonicalBytes(pending.mail));
  if (!result.ok) {
    if (attempt === 'initial') await writeV7File(directory, reviewFile, pin);
    return result;
  }
  await writeV7File(directory, reviewFile, { ...pin, intentId: pending.intentId, reviewId: pending.mail.id, shown: null, decision: null });
  return v7ConsoleStatus(`review-open=${pending.mail.id}`);
};

export const runV7OwnerReview = (args: ReviewArgs, clock: () => number) => withV7Lock(args[1], async () => {
  const [command, directory] = args;
  const loaded = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!loaded.ok) return loaded;
  const owner = loaded.value;
  const { genesis, keys, issuer, staticRecord } = owner;
  if (!issuer || !staticRecord || !await verifyV7OwnerPolicy(owner, issuer.roster, issuer.grant)) return v7Refused();
  const trust = v7ApprovalAuthority(issuer.roster, issuer.grant);
  const prior = await readV7File(join(directory, reviewFile), v7OwnerReviewPinSchema);
  if (!prior.ok) return prior;
  const now = clock();
  if (!Number.isSafeInteger(now) || now < (prior.value?.clockFloor ?? 0)) return v7ApprovalExpired();
  const current = v7ApprovalCurrent(trust, now);
  const pin: ReviewPin = { ...(prior.value ?? { format: 7, intentId: null, reviewId: null, shown: null, decision: null }), clockFloor: now };
  await writeV7File(directory, reviewFile, pin);
  if (!current && (command !== 'review-decide' || !pin.decision)) return v7ApprovalExpired();
  const { tenantId } = genesis.body;
  const signer = v7PrivateKey(tenantId, 'owner-signing', keys.signing, genesis.body.signing);
  const target = v7PublicKey(tenantId, 'executor-recipient', trust.executor.recipient);
  if (!signer || !target || target.kid !== issuer.grant.body.header.executorRecipient) return v7Refused();
  if (command === 'review-open') {
    const intentId = args[2];
    const path = resolve(args[3]);
    const { pending, ...stable } = pin;
    const grant = trust.coordinates.grant;
    if (pending && pending.grant === grant && now < pending.expiresAt) {
      if (pending.path !== path || pending.intentId !== intentId) return v7ApprovalConflict('Local v7 review export is pending');
      return publishReview(directory, stable, pending, 'recovery');
    }
    const expiresAt = Math.min(now + v7ReviewMs, trust.deadline);
    const mail = await sealV7Approval('review-open', tenantId, {
      ...trust.coordinates, intentId, requestNonce: v7Nonce(), issuedAt: now, expiresAt,
    }, signer, target);
    const checkedAt = clock();
    if (!Number.isSafeInteger(checkedAt) || checkedAt < now) return v7ApprovalExpired();
    const observed = { ...stable, clockFloor: checkedAt };
    if (checkedAt >= expiresAt) {
      await writeV7File(directory, reviewFile, observed);
      return v7ApprovalExpired();
    }
    const staged = v7OwnerReviewPinSchema.shape.pending.unwrap().safeParse({ intentId, path, grant, expiresAt, mail });
    if (!staged.success) {
      await writeV7File(directory, reviewFile, observed);
      return v7ApprovalInvalid();
    }
    await writeV7File(directory, reviewFile, { ...observed, pending: staged.data });
    return publishReview(directory, observed, staged.data, 'initial');
  }
  if (!pin.intentId || !pin.reviewId || pin.decision === undefined) return v7ApprovalInvalid();
  const mail = await requireV7File(args[2], v7MailRecordSchema);
  if (!mail.ok) return mail;
  const recipient = v7PrivateKey(tenantId, 'owner-review', keys.recipient, genesis.body.recipient);
  if (!recipient) return v7Refused();
  const challenge = await openV7Approval(mail.value, 'challenge', tenantId, v7ApprovalChallengeSchema,
    { purpose: 'executor-signing', spki: trust.executor.signing }, recipient);
  if (!challenge.ok) return challenge;
  const { binding, intent, effect } = challenge.value;
  const effectDigest = v7ApprovalEffectDigest(effect);
  if (binding.reviewId !== pin.reviewId || binding.effectDigest !== effectDigest) return v7ApprovalInvalid();
  const exportDecision = async (decision: typeof mail.value, path: string) => {
    const exported = await publishV7Bytes(path, v7CanonicalBytes(decision));
    return exported.ok ? v7ConsoleStatus(`decision=${decision.id}`) : exported;
  };
  if (command === 'review-decide' && pin.decision) {
    const { challengeId, choice, mail: stored } = pin.decision;
    if (challengeId !== mail.value.id || challengeId !== args[3] || choice !== args[4]) return v7ApprovalInvalid();
    return exportDecision(stored, args[5]);
  }
  const { peer, ...reviewed } = effect;
  if (!Buffer.from(v7CanonicalBytes(reviewed)).equals(v7CanonicalBytes(trust.effect))) return v7ApprovalInvalid();
  const checkedAt = clock();
  if (checkedAt < now || !v7ApprovalCurrent(trust, checkedAt)) return v7ApprovalExpired();
  const checked = verifyV7ApprovalBinding(binding, intent, trust, { object: v7ObjectId(staticRecord.body), intentId: pin.intentId, effectDigest }, checkedAt);
  if (!checked.ok) return checked;
  if (command === 'review') {
    await writeV7File(directory, reviewFile, { ...pin, shown: pin.decision ? null : mail.value.id, clockFloor: checkedAt });
    return v7ConsoleStatus(JSON.stringify({ challenge: mail.value.id, agent: binding.agent, credential: binding.credential,
      agentSuppliedPurpose: intent.body.purpose, effect: { ...reviewed, peer }, resultAudience: binding.reply, intentExpiresAt: intent.body.expiresAt,
      challengeExpiresAt: binding.expiresAt, authorityExpiresAt: trust.deadline, executorConnectivity: 'unknown' }));
  }
  if (pin.shown !== mail.value.id || pin.shown !== args[3]) return v7ApprovalInvalid();
  const decision = await sealV7Approval('decision', tenantId, {
    binding, challengeId: mail.value.id, decision: args[4], decidedAt: checkedAt,
  }, signer, target);
  const decidedAt = clock();
  if (!Number.isSafeInteger(decidedAt) || decidedAt < checkedAt || decidedAt >= binding.expiresAt) return v7ApprovalExpired();
  await writeV7File(directory, reviewFile, { ...pin, shown: null, clockFloor: decidedAt,
    decision: { challengeId: mail.value.id, choice: args[4], mail: decision } });
  return exportDecision(decision, args[5]);
});
