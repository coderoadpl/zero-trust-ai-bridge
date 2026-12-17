import {
  v7ReadPolicySchema, type V7Assurance, type V7DeviceFixture, type V7Grant,
  type V7LocalHead, type V7OwnerFixture, type V7Roster,
} from '#core/contract/v7-enrollment.ts';
import { v7CompiledHaRead, v7CompiledRead, v7CompiledStatusRead, v7IsStatusReadProfile, v7ReadProfile, type V7ReadProfileId } from '#core/contract/v7-scoped-read.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { conflict, credentialExpired, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { retainV7Receipts } from './v7-approval-journal.ts';
import { v7Digest, v7PrivateKey, v7ProposalPin, v7PublicKey, v7RecipientPurpose, v7Sign, v7SignedDigest, v7SigningPurpose, v7Verify } from './v7-credentials.ts';
import { v7Current, v7Refused, v7RosterPin, verifyV7Roster } from './v7-enrollment.ts';
import { openV7DataKey, sealV7DataKey } from './v7-hpke.ts';

const lease = 15 * 60_000;
const profiles = Object.freeze({
  'fixture.read.v1': v7Digest('compiled-read-profile', v7CompiledRead),
  'fixture.status.v1': v7Digest('compiled-read-profile', v7CompiledStatusRead),
  'ha.rest.status.v1': v7Digest('compiled-read-profile', v7CompiledHaRead),
});
export const v7ProfileIdFromDigest = (digest: string): V7ReadProfileId | undefined => {
  if (digest === profiles['fixture.read.v1']) return 'fixture.read.v1';
  if (digest === profiles['fixture.status.v1']) return 'fixture.status.v1';
  if (digest === profiles['ha.rest.status.v1']) return 'ha.rest.status.v1';
  return undefined;
};

const policyBytes = (id: V7ReadProfileId, { poolId, secretId }: V7Roster['genesis']['body']) =>
  v7CanonicalBytes({ ...v7ReadProfile(id), poolId, secretId, staticVersion: 1 });

const matchesPolicy = (wire: Uint8Array, digest: string, genesis: V7Roster['genesis']['body']) => {
  const id = v7ProfileIdFromDigest(digest);
  return id !== undefined && parseV7Wire(v7ReadPolicySchema, wire).ok && Buffer.from(policyBytes(id, genesis)).equals(wire);
};
const grantInfo = (tenantId: string, kid: string) => v7CanonicalBytes([v7Protocol, 'read-grant', tenantId, kid]);

const audiences = (roster: V7Roster) => {
  const { tenantId, recipient } = roster.genesis.body;
  const executor = roster.executor.body.proposal;
  const agent = roster.agent.body.proposal;
  const executorRecipient = v7PublicKey(tenantId, 'executor-recipient', executor.recipient);
  const ownerReview = v7PublicKey(tenantId, 'owner-review', recipient);
  const agentSigning = v7PublicKey(tenantId, 'agent-signing', agent.signing);
  const replyAudience = v7PublicKey(tenantId, 'agent-reply', agent.recipient);
  if (!executorRecipient || !ownerReview || !agentSigning || !replyAudience) return undefined;
  return { executorRecipient, ownerReview, agentSigning: agentSigning.kid, replyAudience: replyAudience.kid,
    executorId: executor.id, agentId: agent.id };
};

export const issueV7Grant = async (owner: V7OwnerFixture, roster: V7Roster, previous: V7Grant | undefined,
  assurance: V7Assurance, clock: () => number, requestedProfile?: V7ReadProfileId): Promise<Result<V7Grant, AppError>> => {
  const { genesis } = owner;
  const { tenantId, generation, signing } = genesis.body;
  const targets = audiences(roster);
  const key = v7PrivateKey(tenantId, 'owner-signing', owner.keys.signing, signing);
  if (!targets || !key) return v7Refused();
  const rosterPin = v7RosterPin(roster);
  if (previous && (previous.body.header.roster !== rosterPin ||
    previous.body.header.epoch === Number.MAX_SAFE_INTEGER || !v7Verify(previous, tenantId, 'owner-signing', signing))) return v7Refused();
  const selected = previous ? v7ProfileIdFromDigest(previous.body.header.profile) : (requestedProfile ?? 'fixture.read.v1');
  if (!selected || (requestedProfile !== undefined && requestedProfile !== selected) ||
    (v7IsStatusReadProfile(selected) && assurance !== 'software-fixture')) return v7Refused();
  const now = clock();
  if (!verifyV7Roster(roster, v7SignedDigest(genesis), now) || (previous && previous.body.header.issuedAt > now)) return v7Refused();
  const { agentSigning, replyAudience, agentId, executorId, executorRecipient, ownerReview } = targets;
  const header: V7Grant['body']['header'] = { tenantId, generation, executorId, agentId, executorRecipient: executorRecipient.kid,
    agentSigning, replyAudience, roster: rosterPin, profile: profiles[selected], assurance, epoch: (previous?.body.header.epoch ?? 0) + 1,
    previous: previous ? v7SignedDigest(previous) : null, issuedAt: now,
    expiresAt: Math.min(now + lease, roster.executor.body.expiresAt, roster.agent.body.expiresAt) };
  const plain = policyBytes(selected, genesis.body);
  const aad = v7CanonicalBytes(header);
  try {
    const executorBox = await sealV7DataKey(executorRecipient.publicKey, grantInfo(tenantId, executorRecipient.kid), aad, plain);
    const ownerBox = await sealV7DataKey(ownerReview.publicKey, grantInfo(tenantId, ownerReview.kid), aad, plain);
    if (!v7Current(header, clock(), lease)) return v7GrantExpired();
    return ok(v7Sign('read-grant', tenantId, { header, executor: executorBox, ownerReview: ownerBox }, key));
  } finally {
    plain.fill(0);
  }
};

export const verifyGrantRecord = (roster: V7Roster, grant: V7Grant, genesisPin: string) => {
  const { header } = grant.body;
  const { tenantId, signing } = roster.genesis.body;
  const targets = audiences(roster);
  return targets !== undefined && verifyV7Roster(roster, genesisPin, header.issuedAt) &&
    header.tenantId === tenantId && header.roster === v7RosterPin(roster) && v7ProfileIdFromDigest(header.profile) !== undefined &&
    header.executorId === targets.executorId && header.executorRecipient === targets.executorRecipient.kid &&
    header.agentId === targets.agentId && header.agentSigning === targets.agentSigning && header.replyAudience === targets.replyAudience &&
    header.expiresAt <= Math.min(roster.executor.body.expiresAt, roster.agent.body.expiresAt) &&
    v7Current(header, header.issuedAt, lease) && v7Verify(grant, tenantId, 'owner-signing', signing);
};

type GrantIdentity = Pick<V7DeviceFixture, 'proposal' | 'genesis' | 'keys'>;

const verifyGrantAuthority = (device: GrantIdentity, roster: V7Roster, grant: V7Grant) => {
  const { proposal, genesis, keys } = device;
  const { tenantId } = genesis.body;
  if (grant.body.header.assurance !== 'software-fixture' ||
    !verifyGrantRecord(roster, grant, v7SignedDigest(genesis)) ||
    v7ProposalPin(roster[proposal.role].body.proposal) !== v7ProposalPin(proposal) ||
    !v7PrivateKey(tenantId, v7SigningPurpose(proposal.role), keys.signing, proposal.signing)) return undefined;
  return v7PrivateKey(tenantId, v7RecipientPurpose(proposal.role), keys.recipient, proposal.recipient);
};

export const verifyGrantPolicy = async (device: GrantIdentity, roster: V7Roster, grant: V7Grant): Promise<Result<true, AppError>> => {
  const recipient = verifyGrantAuthority(device, roster, grant);
  if (!recipient) return v7Refused();
  const { header, executor } = grant.body;
  if (device.proposal.role === 'agent') return ok(true);
  const plain = await openV7DataKey(recipient, grantInfo(header.tenantId, recipient.kid), v7CanonicalBytes(header), executor);
  if (!plain) return v7Refused();
  try {
    return matchesPolicy(plain, header.profile, roster.genesis.body) ? ok(true) : v7Refused();
  } finally {
    plain.fill(0);
  }
};

const checkGrantTime = (grant: V7Grant, clock: () => number, floor: number) => {
  const now = clock();
  if (!Number.isSafeInteger(now)) return v7Refused();
  if (now < floor) return err(conflict('Local v7 clock would roll back'));
  return ok({ now, current: v7Current(grant.body.header, now, lease) });
};

export const v7GrantExpired = () => err(credentialExpired('Local v7 grant is not current'));

type PreviousAuthority = {
  previous: V7LocalHead;
  readLink?: ((epoch: number) => Promise<Result<V7Grant, AppError>>) | undefined;
};

const follows = (next: V7Grant, previous: V7Grant) => {
  const header = next.body.header;
  return header.epoch === previous.body.header.epoch + 1 && header.previous === v7SignedDigest(previous) &&
    header.profile === previous.body.header.profile && header.issuedAt >= previous.body.header.issuedAt;
};

const verifyContinuation = async (device: GrantIdentity, roster: V7Roster, grant: V7Grant,
  authority: PreviousAuthority): Promise<Result<true, AppError>> => {
  const { previous, readLink } = authority;
  const fork = () => err(conflict('Local v7 head would roll back or fork'));
  if (v7RosterPin(previous.roster) !== v7RosterPin(roster)) return fork();
  let link = previous.grant;
  const genesisPin = v7SignedDigest(device.genesis);
  for (let epoch = link.body.header.epoch + 1; epoch < grant.body.header.epoch; epoch += 1) {
    if (!readLink) return fork();
    const next = await readLink(epoch);
    if (!next.ok) return next;
    if (!follows(next.value, link) || !verifyGrantRecord(roster, next.value, genesisPin)) return fork();
    link = next.value;
  }
  return follows(grant, link) ? ok(true) : fork();
};

export const authenticateV7Head = async (device: GrantIdentity, roster: V7Roster, grant: V7Grant,
  authority: { initialPin: string } | PreviousAuthority) => {
  const { epoch, previous } = grant.body.header;
  if ('initialPin' in authority) {
    if (authority.initialPin !== v7SignedDigest(grant) || epoch !== 1 || previous !== null) return v7Refused();
  } else {
    const verified = await verifyContinuation(device, roster, grant, authority);
    if (!verified.ok) return verified;
  }
  const valid = await verifyGrantPolicy(device, roster, grant);
  if (!valid.ok) return valid;
  const prior = 'previous' in authority ? authority.previous : undefined;
  return ok({ roster, grant, prior, issuedAt: grant.body.header.issuedAt });
};

export const acceptV7Head = async (device: GrantIdentity, roster: V7Roster, grant: V7Grant, clock: () => number,
  authority: { initialPin: string } | PreviousAuthority): Promise<Result<V7LocalHead, AppError>> => {
  const authenticated = await authenticateV7Head(device, roster, grant, authority);
  if (!authenticated.ok) return authenticated;
  const decision = checkGrantTime(grant, clock, 'previous' in authority ? authority.previous.clockFloor : 0);
  if (!decision.ok) return decision;
  if (!decision.value.current) return v7GrantExpired();
  const { prior } = authenticated.value;
  const receipts = retainV7Receipts(prior?.receiptOutbox, prior?.approvalJournal, decision.value.now);
  if (!receipts.ok) return receipts;
  return ok({ roster, grant, clockFloor: decision.value.now, staticObjectId: prior?.staticObjectId ?? null, ...(receipts.value.length ? { receiptOutbox: receipts.value } : {}) });
};

export const reopenV7Head = async (device: GrantIdentity, head: V7LocalHead, clock: () => number) => {
  const valid = await verifyGrantPolicy(device, head.roster, head.grant);
  if (!valid.ok) return valid;
  const decision = checkGrantTime(head.grant, clock, head.clockFloor);
  return decision.ok ? ok({ head: { ...head, clockFloor: decision.value.now }, current: decision.value.current }) : decision;
};

export const verifyV7OwnerPolicy = async (owner: V7OwnerFixture, roster: V7Roster, grant: V7Grant) => {
  const { tenantId, recipient: spki } = owner.genesis.body;
  const recipient = v7PrivateKey(tenantId, 'owner-review', owner.keys.recipient, spki);
  if (!recipient || !verifyGrantRecord(roster, grant, v7SignedDigest(owner.genesis))) return false;
  const { header, ownerReview } = grant.body;
  const plain = await openV7DataKey(recipient, grantInfo(tenantId, recipient.kid), v7CanonicalBytes(header), ownerReview);
  if (!plain) return false;
  try {
    return matchesPolicy(plain, header.profile, owner.genesis.body);
  } finally {
    plain.fill(0);
  }
};
