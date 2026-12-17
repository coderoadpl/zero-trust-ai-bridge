import { randomBytes } from 'node:crypto';

import { v7EffectDeadline, v7IntentMs, v7ReviewMs, type V7ApprovalBinding, type V7ApprovalChallenge, type V7ApprovalReceipt,
  v7ApprovalChallengeSchema, type V7JobIntent } from '#core/contract/v7-approval.ts';
import type { V7Grant, V7Roster } from '#core/contract/v7-enrollment.ts';
import { v7CompiledHaRead, v7CompiledRead, v7CompiledStatusRead, v7IsStatusReadProfile, type V7FixturePeerIdentity } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid, conflict, credentialExpired, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7SignedDigest, v7Verify } from './v7-credentials.ts';
import { v7Refused, verifyV7Roster } from './v7-enrollment.ts';
import { v7ProfileIdFromDigest, verifyGrantRecord } from './v7-policy.ts';

export const v7Nonce = () => randomBytes(32).toString('base64url');
export const v7ApprovalConflict = (message: string) => err(conflict(message));
export const v7ApprovalInvalid = () => err(approvalInvalid('Invalid v7 approval'));
export const v7ApprovalExpired = () => err(credentialExpired('V7 approval deadline passed'));
export const v7ApprovalNotYetValid = () => err(conflict('V7 approval input is not yet valid', 'delivery-deferred'));
type V7Interval = { issuedAt: number; expiresAt: number };
export const checkV7ApprovalWindow = (interval: V7Interval, now: number, max: number, deadline: number): Result<true, AppError> => {
  const { issuedAt, expiresAt } = interval;
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt) || issuedAt < 1 ||
    issuedAt >= expiresAt || expiresAt > deadline || expiresAt - issuedAt > max) return v7ApprovalInvalid();
  if (!Number.isSafeInteger(now) || now < 1) return v7ApprovalConflict('Invalid local v7 clock observation');
  if (now < issuedAt) return v7ApprovalNotYetValid();
  return now < expiresAt ? ok(true) : v7ApprovalExpired();
};
const effectFields = <T>(profile: T) => Object.freeze({ ...profile, dataLeavingDevice: 'bearer-credential-only', irreversible: false } as const);
const batchEffect = effectFields({
  operation: v7CompiledRead.operation, operationVersion: v7CompiledRead.operationVersion, method: v7CompiledRead.method,
  origin: v7CompiledRead.origin, path: v7CompiledRead.path, projection: v7CompiledRead.projection, fields: v7CompiledRead.fields,
});
const liveEffect = effectFields({
  operation: v7CompiledStatusRead.operation, operationVersion: v7CompiledStatusRead.operationVersion, method: v7CompiledStatusRead.method,
  origin: v7CompiledStatusRead.origin, path: v7CompiledStatusRead.path, projection: v7CompiledStatusRead.projection, fields: v7CompiledStatusRead.fields,
  mode: v7CompiledStatusRead.mode, args: Object.freeze({}),
});

const haEffect = effectFields({
  operation: v7CompiledHaRead.operation, operationVersion: v7CompiledHaRead.operationVersion, method: v7CompiledHaRead.method,
  origin: v7CompiledHaRead.origin, path: v7CompiledHaRead.path, projection: v7CompiledHaRead.projection, fields: v7CompiledHaRead.fields,
  mode: v7CompiledHaRead.mode, args: Object.freeze({}),
});
const effects = Object.freeze({ 'fixture.read.v1': batchEffect, 'fixture.status.v1': liveEffect, 'ha.rest.status.v1': haEffect });
type CompiledEffect = (typeof effects)[keyof typeof effects];

const intentOperation = (effect: CompiledEffect) =>
  'mode' in effect ? { operation: effect.operation, operationVersion: effect.operationVersion,
    projection: effect.projection, args: effect.args, mode: effect.mode } :
    { operation: effect.operation, operationVersion: effect.operationVersion, projection: effect.projection, args: {} };

export const v7ApprovalEffectDigest = (effect: CompiledEffect & { peer: V7FixturePeerIdentity }) => v7Digest('canonical-fixture-effect', effect);

export const v7MatchesReceiptOutcome = (profileDigest: string, outcome: V7ApprovalReceipt['outcome']) => {
  const profileId = v7ProfileIdFromDigest(profileDigest);
  if (!profileId) return false;
  if (outcome.status === 'ok') return v7IsStatusReadProfile(profileId) === ('upstreamStatus' in outcome.projection);
  return !('code' in outcome) || v7IsStatusReadProfile(profileId);
};

export const v7ApprovalAuthority = (roster: V7Roster, grant: V7Grant) => {
  const { body: genesis } = roster.genesis;
  const { header } = grant.body;
  const executor = roster.executor.body.proposal;
  const agent = roster.agent.body.proposal;
  const coordinates = {
    tenant: genesis.tenantId, executor: executor.id, executorCert: v7SignedDigest(roster.executor),
    agent: agent.id, credential: roster.agent.body.serial, grant: v7SignedDigest(grant), epoch: header.epoch, owner: genesis.ownerId,
  };
  const resource = { pool: genesis.poolId, secret: genesis.secretId, staticVersion: 1 as const };
  const request = { ...coordinates, ...resource, reply: header.replyAudience, profile: header.profile };
  const profileId = v7ProfileIdFromDigest(header.profile);
  if (!profileId) throw new Error('Unverified v7 profile digest');
  const effect = effects[profileId];
  return { coordinates, request, resource, genesis, executor, agent, roster, grant, effect, profileId, operation: intentOperation(effect),
    deadline: v7EffectDeadline(header.expiresAt, genesis.expiresAt, roster.executor.body.expiresAt, roster.agent.body.expiresAt).at };
};
export type V7ApprovalAuthority = ReturnType<typeof v7ApprovalAuthority>;

export const v7ApprovalChallengeDeadline = (trust: V7ApprovalAuthority, intent: number, reviewOpen: number, challenge: number) =>
  v7EffectDeadline(trust.deadline, intent, reviewOpen, challenge);

export const v7ApprovalCurrent = (trust: V7ApprovalAuthority, now: number) => now < trust.deadline &&
  trust.grant.body.header.issuedAt <= now && trust.grant.body.header.assurance === 'software-fixture' &&
  verifyV7Roster(trust.roster, v7SignedDigest(trust.roster.genesis), now) &&
  verifyGrantRecord(trust.roster, trust.grant, v7SignedDigest(trust.roster.genesis));

export const matchesV7Coordinates = <T extends object>(actual: T, expected: Partial<T>) =>
  Object.entries(expected).every(([key, value]) => Object.hasOwn(actual, key) && Object.entries(actual).some(
    ([candidate, coordinate]) => candidate === key && coordinate === value,
  ));

export const verifyV7Intent = (intent: V7JobIntent, trust: V7ApprovalAuthority, now: number): Result<true, AppError> => {
  const { body } = intent;
  const { operation, operationVersion, projection, args } = body;
  const tuple = { operation, operationVersion, projection, args, ...('mode' in body ? { mode: body.mode } : {}) };
  if (!matchesV7Coordinates(body, trust.request) || !Buffer.from(v7CanonicalBytes(tuple)).equals(v7CanonicalBytes(trust.operation)) ||
    !v7Verify(intent, trust.coordinates.tenant, 'agent-signing', trust.agent.signing)) return v7Refused();
  return checkV7ApprovalWindow(body, now, v7IntentMs, trust.deadline);
};

const stateDigest = (trust: V7ApprovalAuthority, object: string) => v7Digest('fixture-resource-state', { ...trust.resource, object });

export const makeV7ApprovalChallenge = (trust: V7ApprovalAuthority, intent: V7JobIntent, object: string,
  intentId: string, reviewId: string, now: number, peer: V7FixturePeerIdentity): V7ApprovalChallenge => {
  const approvedEffect = v7ApprovalChallengeSchema.shape.effect.parse({ ...trust.effect, peer });
  return {
    binding: { ...trust.request, job: intent.body.job, intentId, reviewId, intentDigest: v7SignedDigest(intent),
      nonce: v7Nonce(), effectDigest: v7ApprovalEffectDigest(approvedEffect), stateDigest: stateDigest(trust, object),
      issuedAt: now, expiresAt: v7EffectDeadline(trust.deadline, intent.body.expiresAt, now + v7ReviewMs).at },
    intent, effect: approvedEffect,
  };
};

export const verifyV7ApprovalBinding = (binding: V7ApprovalBinding, intent: V7JobIntent, trust: V7ApprovalAuthority,
  expected: { object: string; intentId: string; effectDigest: string }, now: number): Result<true, AppError> => {
  const valid = verifyV7Intent(intent, trust, intent.body.issuedAt);
  if (!valid.ok) return valid;
  if (!matchesV7Coordinates(binding, trust.request) || binding.job !== intent.body.job || binding.intentId !== expected.intentId ||
    binding.intentDigest !== v7SignedDigest(intent) || binding.effectDigest !== expected.effectDigest ||
    binding.stateDigest !== stateDigest(trust, expected.object) || binding.issuedAt < intent.body.issuedAt) return v7ApprovalInvalid();
  return checkV7ApprovalWindow(binding, now, v7ReviewMs, v7EffectDeadline(trust.deadline, intent.body.expiresAt).at);
};
