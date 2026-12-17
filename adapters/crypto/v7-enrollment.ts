import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

import {
  type V7Challenge, type V7DeviceFixture, type V7Genesis, type V7OwnerFixture, type V7ParticipantCertificate,
  type V7ParticipantRole, type V7PendingChallenge, type V7Proof, type V7Proposal, type V7Roster,
} from '#core/contract/v7-enrollment.ts';
import { classifyV7EffectTime, v7EffectDeadline } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';
import { conflict, credentialExpired, forbidden, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import {
  v7Digest, v7NewKey, v7PrivateKey, v7ProposalPin, v7PublicKey, v7RecipientPurpose, v7Sign,
  v7SignedDigest, v7SigningPurpose, v7Verify,
} from './v7-credentials.ts';
import { openV7DataKey, sealV7DataKey } from './v7-hpke.ts';

const v7Day = 86_400_000;
const challengeDuration = 60_000;
export const v7Refused = () => err(forbidden('Local v7 authority refused'));
export const v7Current = (interval: { issuedAt: number; expiresAt: number }, now: number, max: number) =>
  Number.isSafeInteger(now) && interval.issuedAt <= now && now < interval.expiresAt && interval.expiresAt - interval.issuedAt <= max;

export const initializeV7Owner = (now: number) => {
  const tenantId = randomUUID();
  const root = v7NewKey(tenantId, 'root-signing');
  const recovery = v7NewKey(tenantId, 'recovery-recipient');
  const signer = v7NewKey(tenantId, 'owner-signing');
  const review = v7NewKey(tenantId, 'owner-review');
  const rootKey = v7PrivateKey(tenantId, 'root-signing', root.priv, root.pub);
  if (!rootKey) return v7Refused();
  const body: V7Genesis['body'] = {
    tenantId, generation: 1, root: root.pub, recovery: recovery.pub, ownerId: randomUUID(), signing: signer.pub,
    recipient: review.pub, authority: 'enroll-agent-and-issue-policy', issuedAt: now, expiresAt: now + v7Day,
    poolId: randomUUID(), secretId: randomUUID(),
  };
  const owner: V7OwnerFixture = { format: 7, kind: 'owner-fixture', genesis: v7Sign('enrollment-genesis', tenantId, body, rootKey),
    keys: { signing: signer.priv, recipient: review.priv }, issuer: null, staticRecord: null };
  return ok({ owner, recoveryKeys: { signing: root.priv, recipient: recovery.priv } });
};

export const verifyV7Genesis = (genesis: V7Genesis, pin: string, now: number) => {
  const { body } = genesis;
  const { tenantId } = body;
  return v7SignedDigest(genesis) === pin && v7Current(body, now, v7Day) &&
    v7Verify(genesis, tenantId, 'root-signing', body.root) &&
    [v7PublicKey(tenantId, 'owner-signing', body.signing), v7PublicKey(tenantId, 'owner-review', body.recipient),
      v7PublicKey(tenantId, 'recovery-recipient', body.recovery)].every(Boolean);
};

export const proposeV7Device = (genesis: V7Genesis, pin: string, role: V7ParticipantRole, now: number): Result<V7DeviceFixture, AppError> => {
  if (!verifyV7Genesis(genesis, pin, now)) return v7Refused();
  const { tenantId } = genesis.body;
  const signing = v7NewKey(tenantId, v7SigningPurpose(role));
  const recipient = v7NewKey(tenantId, v7RecipientPurpose(role));
  return ok({ genesis,
    proposal: { format: 7, kind: 'enrollment-proposal', tenantId, genesis: pin, role, id: randomUUID(),
      signing: signing.pub, recipient: recipient.pub, assurance: 'software-fixture' },
    keys: { signing: signing.priv, recipient: recipient.priv } });
};

const genesisKeys = (genesis: V7Genesis) => [genesis.body.root, genesis.body.recovery, genesis.body.signing, genesis.body.recipient];
export const fitsGenesis = (proposal: V7Proposal, genesis: V7Genesis) =>
  proposal.tenantId === genesis.body.tenantId && proposal.genesis === v7SignedDigest(genesis) &&
  ![proposal.signing, proposal.recipient].some((key) => genesisKeys(genesis).includes(key));
const challengeInfo = (tenantId: string, kid: string) => v7CanonicalBytes([v7Protocol, 'enrollment-challenge', tenantId, kid]);
const possession = (value: Uint8Array) => v7Digest('enrollment-possession', Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64url'));

export const challengeV7Device = async (owner: V7OwnerFixture, proposal: V7Proposal, pin: string, clock: () => number): Promise<Result<V7PendingChallenge, AppError>> => {
  const { genesis } = owner;
  const { tenantId } = genesis.body;
  if (!fitsGenesis(proposal, genesis) || v7ProposalPin(proposal) !== pin ||
    !v7PublicKey(tenantId, v7SigningPurpose(proposal.role), proposal.signing)) return v7Refused();
  const recipient = v7PublicKey(tenantId, v7RecipientPurpose(proposal.role), proposal.recipient);
  const signer = v7PrivateKey(tenantId, 'owner-signing', owner.keys.signing, genesis.body.signing);
  if (!recipient || !signer) return v7Refused();
  const now = clock();
  if (!v7Current(genesis.body, now, v7Day)) return v7Refused();
  const context = { tenantId, proposal, nonce: randomBytes(32).toString('base64url'), issuedAt: now,
    expiresAt: Math.min(now + challengeDuration, genesis.body.expiresAt) };
  const secret = randomBytes(32);
  try {
    const box = await sealV7DataKey(recipient.publicKey, challengeInfo(tenantId, recipient.kid), v7CanonicalBytes(context), secret);
    if (!v7Current(context, clock(), challengeDuration)) return v7Refused();
    const challenge = v7Sign('enrollment-challenge', tenantId, { context, box }, signer);
    return ok({ format: 7, kind: 'pending-challenge', challenge, possession: possession(secret) });
  } finally {
    secret.fill(0);
  }
};

export const prepareV7Proof = async (device: Pick<V7DeviceFixture, 'genesis' | 'proposal' | 'keys'>, challenge: V7Challenge) => {
  const { genesis, proposal, keys } = device;
  const { tenantId } = genesis.body;
  const { context, box } = challenge.body;
  if (v7ProposalPin(context.proposal) !== v7ProposalPin(proposal) || context.tenantId !== tenantId ||
    !v7Verify(challenge, tenantId, 'owner-signing', genesis.body.signing) || !v7Current(context, context.issuedAt, challengeDuration) ||
    !v7Current(genesis.body, genesis.body.issuedAt, v7Day)) return v7Refused();
  const recipient = v7PrivateKey(tenantId, v7RecipientPurpose(proposal.role), keys.recipient, proposal.recipient);
  const signer = v7PrivateKey(tenantId, v7SigningPurpose(proposal.role), keys.signing, proposal.signing);
  if (!recipient || !signer) return v7Refused();
  const secret = await openV7DataKey(recipient, challengeInfo(tenantId, recipient.kid), v7CanonicalBytes(context), box);
  if (!secret) return v7Refused();
  try {
    const digest = v7SignedDigest(challenge);
    const response = possession(secret);
    const proof = v7Sign('enrollment-proof', tenantId, { context, challenge: digest, possession: response }, signer);
    return ok({ proof, issuedAt: Math.max(context.issuedAt, genesis.body.issuedAt), deadline: v7EffectDeadline(context.expiresAt, genesis.body.expiresAt) });
  } finally {
    secret.fill(0);
  }
};

export const proveV7Device = async (device: Pick<V7DeviceFixture, 'genesis' | 'proposal' | 'keys'>,
  challenge: V7Challenge, clock: () => number | undefined): Promise<Result<V7Proof, AppError>> => {
  const prepared = await prepareV7Proof(device, challenge);
  if (!prepared.ok) return prepared;
  const now = clock();
  const status = classifyV7EffectTime(now, prepared.value.deadline);
  if (now === undefined || status === 'rollback') return err(conflict('Invalid v7 enrollment clock observation'));
  if (status === 'expired') return err(credentialExpired());
  return now >= prepared.value.issuedAt ? ok(prepared.value.proof) : v7Refused();
};

export const certifyV7Device = (owner: V7OwnerFixture, role: V7ParticipantRole, pending: V7PendingChallenge,
  proof: V7Proof, clock: () => number, rootPrivate?: string): Result<V7ParticipantCertificate, AppError> => {
  const { genesis } = owner;
  const { tenantId } = genesis.body;
  const { context } = pending.challenge.body;
  const { proposal } = context;
  if (proposal.role !== role || context.tenantId !== tenantId || !v7Verify(pending.challenge, tenantId, 'owner-signing', genesis.body.signing) || !fitsGenesis(proposal, genesis) ||
    proof.body.challenge !== v7SignedDigest(pending.challenge) ||
    v7Digest('challenge-context', proof.body.context) !== v7Digest('challenge-context', context) ||
    !v7Verify(proof, tenantId, v7SigningPurpose(role), proposal.signing)) return v7Refused();
  const expected = v7DigestSchema.safeParse(pending.possession);
  const supplied = v7DigestSchema.safeParse(proof.body.possession);
  if (!expected.success || !supplied.success ||
    !timingSafeEqual(Buffer.from(expected.data, 'base64url'), Buffer.from(supplied.data, 'base64url'))) return v7Refused();
  const signer = role === 'executor' ? v7PrivateKey(tenantId, 'root-signing', rootPrivate ?? '', genesis.body.root) :
    v7PrivateKey(tenantId, 'owner-signing', owner.keys.signing, genesis.body.signing);
  if (!signer) return v7Refused();
  const serial = randomUUID();
  const now = clock();
  if (!v7Current(genesis.body, now, v7Day) || !v7Current(context, now, challengeDuration)) return v7Refused();
  const body: V7ParticipantCertificate['body'] = { proposal, generation: genesis.body.generation, serial,
    issuedAt: now, expiresAt: genesis.body.expiresAt, allowedPool: role === 'executor' ? genesis.body.poolId : null,
    authority: role === 'executor' ? 'execute-read' : 'request-read' };
  return ok(v7Sign('participant-certificate', tenantId, body, signer));
};

export const v7RosterPin = (roster: V7Roster) => v7Digest('roster-pin', [v7SignedDigest(roster.genesis), v7SignedDigest(roster.executor), v7SignedDigest(roster.agent)]);

export const verifyV7Roster = (roster: V7Roster, genesisPin: string, now: number) => {
  const { genesis, executor, agent } = roster;
  const { tenantId, poolId, root, signing } = genesis.body;
  const e = executor.body;
  const a = agent.body;
  const keys = [e.proposal.signing, e.proposal.recipient, a.proposal.signing, a.proposal.recipient];
  return verifyV7Genesis(genesis, genesisPin, now) && new Set(keys).size === keys.length &&
    new Set([genesis.body.ownerId, e.proposal.id, a.proposal.id]).size === 3 &&
    e.proposal.role === 'executor' && e.authority === 'execute-read' && e.allowedPool === poolId &&
    a.proposal.role === 'agent' && a.authority === 'request-read' && a.allowedPool === null &&
    [e, a].every((cert) => fitsGenesis(cert.proposal, genesis) && cert.expiresAt <= genesis.body.expiresAt &&
      v7Current(cert, now, v7Day) && v7PublicKey(tenantId, v7SigningPurpose(cert.proposal.role), cert.proposal.signing) &&
      v7PublicKey(tenantId, v7RecipientPurpose(cert.proposal.role), cert.proposal.recipient)) &&
    v7Verify(executor, tenantId, 'root-signing', root) && v7Verify(agent, tenantId, 'owner-signing', signing);
};
