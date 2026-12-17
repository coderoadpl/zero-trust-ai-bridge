import { join, resolve } from 'node:path';

import { retainV7Receipts } from '#adapters/crypto/v7-approval-journal.ts';
import { v7ApprovalAuthority, v7ApprovalConflict, v7ApprovalCurrent } from '#adapters/crypto/v7-approval.ts';
import { v7PrivateKey, v7ProposalPin, v7PublicKey } from '#adapters/crypto/v7-credentials.ts';
import { prepareV7Proof, proposeV7Device, v7Refused, verifyV7Genesis } from '#adapters/crypto/v7-enrollment.ts';
import { createV7Directory, isV7FileError, readV7Bytes, requireV7File,
  v7ApprovalStateInvalid, v7DirectoryInvalid, v7PathExists, withV7Lock } from '#adapters/crypto/v7-local-store.ts';
import { authenticateV7Head, v7GrantExpired } from '#adapters/crypto/v7-policy.ts';
import { checkV7ProposalWindow, checkV7SeatWindow, confirmV7SeatStatus, proposeV7SeatSession, publishV7SeatBytes, restoreV7SeatSession, runV7SnapshotCommand,
  runV7TerminalCommand, sampleV7SeatClock, seatClockConflict, verifyV7Archive, v7SeatStatus, withSeat, writeV7SeatProof,
  type V7SeatSession, type V7Terminal } from '#adapters/v7-executor/effect-runtime.ts';
import { v7EffectDeadline, v7ReceiptRecoveryDeadline } from '#core/contract/v7-approval.ts';
import { v7ChallengeSchema, v7GenesisSchema, v7GrantSchema, v7RosterSchema,
  type V7ExecutorArgs, type V7LocalHead, type V7ParticipantRole } from '#core/contract/v7-enrollment.ts';
import { seatHead, type V7SeatIdentity, type V7SeatState } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';

import { v7HpkeSuite, v7TrialStaticHeader, type V7StaticHeader } from '#core/contract/v7-record.ts';

import { checkV7HpkeVector } from '#adapters/crypto/v7-hpke.ts';
import { boundV7Key, generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { v7WireObjectId } from '#adapters/crypto/v7-object-id.ts';
import { authorizeV7StoredVersion, openV7StoredVersion, sealV7StoredVersion, v7StaticConflict } from '#adapters/crypto/v7-record.ts';

import type { V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';

import { runV7ApprovalInSession, type V7AgentArgs, type V7ApprovalArgs } from './approval/composition.ts';

const header: V7StaticHeader = {
  tenantId: '00000000-0000-4000-8000-000000000001',
  poolId: '00000000-0000-4000-8000-000000000002',
  secretId: '00000000-0000-4000-8000-000000000003',
  writeEpoch: 1,
  version: 1,
  type: 'static',
  suite: v7HpkeSuite,
};

export const runExecutorSelfTest = async (): Promise<boolean> => {
  if (!await checkV7HpkeVector()) return false;
  const { tenantId } = header;
  const signer = generateV7KeyPair(tenantId, 'executor-signing');
  const recipient = generateV7KeyPair(tenantId, 'executor-recipient');
  const signingIdentity = boundV7Key(signer.publicKey, tenantId, 'executor-signing', 'public');
  const recipientIdentity = boundV7Key(recipient.publicKey, tenantId, 'executor-recipient', 'public');
  if (!signingIdentity || !recipientIdentity || signingIdentity.kid === recipientIdentity.kid) return false;

  const owner = generateV7KeyPair(tenantId, 'owner-signing');
  const recovery = generateV7KeyPair(tenantId, 'recovery-recipient');
  const sample = Buffer.from('synthetic executor self-test value');
  try {
    const sealed = await sealV7StoredVersion(header, sample, {
      author: owner.privateKey, executor: recipient.publicKey, recovery: recovery.publicKey,
    });
    if (!sealed.ok) return false;
    const opened = await openV7StoredVersion(sealed.value, { expectedHeader: header, author: owner.publicKey, recipient: recipient.privateKey });
    if (!opened.ok) return false;
    const matches = sample.equals(opened.value);
    opened.value.fill(0);
    return matches;
  } finally {
    sample.fill(0);
  }
};

const makeSeatDirectory = (directory: string) => createV7Directory(directory).then(() => 'created' as const).catch((error: unknown) => {
  if (isV7FileError(error, 'EEXIST')) return 'exists' as const;
  if (isV7FileError(error, 'ENOTDIR')) return 'invalid' as const;
  throw error;
});

const proposalOutput = async (seat: V7SeatSession, { proposal, genesis }: V7SeatIdentity, retry: boolean) => {
  const gate = seat.gate(v7EffectDeadline(genesis.body.expiresAt), retry ? { expire: v7Refused } : undefined);
  const published = await publishV7SeatBytes(join(seat.directory, 'proposal.json'), v7CanonicalBytes(proposal), gate);
  return published.ok ? confirmV7SeatStatus(gate, () => `proposal=${v7ProposalPin(proposal)}`, published.value) : published;
};

const propose = async (role: V7ParticipantRole, directory: string, genesisFile: string, pin: string, clock: () => number, terminal?: V7Terminal) => {
  const genesis = await requireV7File(genesisFile, v7GenesisSchema);
  if (!genesis.ok) return genesis;
  const retry = () => withSeat(directory, clock, async (seat) => {
    const { state, identity } = seat.current().record.body;
    if (state.phase !== 'proposed' || identity.proposal.role !== role || identity.proposal.genesis !== pin) return v7Refused();
    if (!verifyV7Genesis(genesis.value, pin, genesis.value.body.issuedAt)) return v7Refused();
    return proposalOutput(seat, identity, true);
  }, undefined, undefined, terminal);
  if (await v7PathExists(directory)) return retry();
  if (!verifyV7Genesis(genesis.value, pin, genesis.value.body.issuedAt)) return v7Refused();
  const admitted = checkV7ProposalWindow(genesis.value.body, clock);
  if (!admitted.ok) return admitted;
  const now = admitted.value;
  const made = await makeSeatDirectory(directory);
  if (made === 'invalid') return v7DirectoryInvalid();
  if (made === 'exists') return v7ApprovalConflict('Local v7 seat was established concurrently');
  return withV7Lock(directory, async (seatDirectory) => {
    const device = proposeV7Device(genesis.value, pin, role, now);
    if (!device.ok) return device;
    const { proposal, keys } = device.value;
    const identity = { genesis: genesis.value, proposal, keys };
    return proposeV7SeatSession(seatDirectory, identity, now, clock, (seat) => proposalOutput(seat, identity, false), terminal);
  }, true);
};

const prove = (directory: string, challengeFile: string, clock: () => number, terminal?: V7Terminal) => withSeat(directory, clock, async (seat) => {
  const { identity, state } = seat.current().record.body;
  if (state.phase !== 'proposed') return v7Refused();
  const challenge = await requireV7File(challengeFile, v7ChallengeSchema);
  if (!challenge.ok) return challenge;
  const prepared = await prepareV7Proof(identity, challenge.value);
  if (!prepared.ok) return prepared;
  const current = await checkV7SeatWindow(seat, prepared.value);
  if (!current.ok) return current;
  const gate = seat.gate(prepared.value.deadline);
  const written = await writeV7SeatProof(gate, seat.directory, prepared.value.proof);
  return written.ok ? confirmV7SeatStatus(gate, () => `proof=${identity.proposal.role}`, written.value) : written;
}, undefined, undefined, terminal);

const grantDeadline = (roster: V7LocalHead['roster'], grant: V7LocalHead['grant']) =>
  v7EffectDeadline(v7ApprovalAuthority(roster, grant).deadline);
const grantGate = (seat: V7SeatSession, head: V7LocalHead) =>
  seat.gate(grantDeadline(head.roster, head.grant), { expire: v7GrantExpired });
const checkpointStatus = (permit: V7EffectPermit, head: V7LocalHead) => `epoch=${head.grant.body.header.epoch} checkpoint=${permit.pin}`;

const confirmOperationalHead = async (seat: V7SeatSession, head: V7LocalHead, pending = false) => {
  const result = await grantGate(seat, head)((permit, actual) => currentGrant(head, actual)
    ? v7SeatStatus(permit, pending ? `epoch=${head.grant.body.header.epoch} pending=intent` : checkpointStatus(permit, head))
    : v7GrantExpired());
  return result.ok ? result.value : result;
};

const accept = (directory: string, rosterFile: string, grantFile: string, clock: () => number, options: { pin?: string | undefined; links?: string },
  terminal?: V7Terminal) =>
  withSeat(directory, clock, async (seat) => {
    const body = seat.current().record.body;
    const previous = seatHead(body);
    const { pin, links } = options;
    const readLink = links === undefined ? undefined : (epoch: number) => requireV7File(join(links, `grant-${epoch}.json`), v7GrantSchema);
    const authority = previous ? (pin === undefined ? { previous, readLink } : undefined) :
      (pin === undefined ? undefined : { initialPin: pin });
    if (!authority) return v7Refused();
    const roster = await requireV7File(rosterFile, v7RosterSchema);
    if (!roster.ok) return roster;
    const grant = await requireV7File(grantFile, v7GrantSchema);
    if (!grant.ok) return grant;
    const authenticated = await authenticateV7Head(body.identity, roster.value, grant.value, authority);
    if (!authenticated.ok) return authenticated;
    const { roster: nextRoster, grant: nextGrant, issuedAt, prior } = authenticated.value;
    const deadline = grantDeadline(nextRoster, nextGrant);
    const current = await checkV7SeatWindow(seat, { issuedAt, deadline }, v7GrantExpired);
    if (!current.ok) return current;
    const policy = { roster: nextRoster, grant: nextGrant };
    const stored = await seat.saveBefore((actual) => {
      let state: V7SeatState;
      if (body.identity.proposal.role === 'executor') {
        const receipts = retainV7Receipts(prior?.receiptOutbox, prior?.approvalJournal, actual);
        if (!receipts.ok) return receipts;
        state = { phase: 'executor', ...policy, staticObjectId: prior?.staticObjectId ?? null, journal: null, outbox: receipts.value };
      } else {
        const { state: existing } = body;
        const before = existing.phase === 'agent-export' ? existing.before : existing.phase === 'agent' ? existing : undefined;
        const candidate = existing.phase === 'agent-export' ? existing.target.export : before?.active;
        const active = candidate && actual < v7ReceiptRecoveryDeadline(candidate.intent.expiresAt) ? candidate : null;
        state = { phase: 'agent', ...policy, active, lastSigned: before?.lastSigned ?? null, received: before?.received ?? [] };
      }
      return { ok: true, value: state };
    }, deadline);
    if (!stored.ok) return stored;
    const installed = seatHead(stored.value.record.body);
    return installed ? confirmOperationalHead(seat, installed) : v7ApprovalStateInvalid();
  }, undefined, undefined, terminal);

const currentGrant = (state: V7LocalHead, now: number) => v7ApprovalCurrent(v7ApprovalAuthority(state.roster, state.grant), now);

const openHead = (directory: string, clock: () => number, terminal?: V7Terminal) => withSeat(directory, clock, async (seat) => {
  const body = seat.current().record.body;
  const head = seatHead(body);
  if (!head) return v7Refused();
  const now = seat.sample();
  if (now === undefined) return seat.refuseClock();
  return confirmOperationalHead(seat, head, body.state.phase === 'agent-export');
}, undefined, undefined, terminal);

const restore = async (directory: string, archive: string, pin: string, clock: () => number, terminal?: V7Terminal) => {
  const verified = await verifyV7Archive(archive, pin);
  if (!verified.ok) return verified;
  const made = await makeSeatDirectory(directory);
  if (made === 'invalid') return v7DirectoryInvalid();
  if (made === 'exists') return v7ApprovalConflict('Local v7 restore requires a new seat directory');
  return withV7Lock(directory, async (seatDirectory) => {
    const body = verified.value.record.body;
    const head = seatHead(body);
    if (!head) return v7ApprovalStateInvalid();
    const now = sampleV7SeatClock(clock);
    if (now === undefined || now < body.clockFloor) return seatClockConflict();
    return restoreV7SeatSession(seatDirectory, verified.value, now, clock, (seat) => confirmOperationalHead(seat, head), terminal);
  }, true);
};

const staticFile = (directory: string, id: string) => join(directory, `static-${id}.json`);

const staticAuthority = ({ genesis, proposal, keys }: V7SeatIdentity) => {
  const { tenantId, signing } = genesis.body;
  const author = v7PublicKey(tenantId, 'owner-signing', signing);
  const recipient = v7PrivateKey(tenantId, 'executor-recipient', keys.recipient, proposal.recipient);
  return author && recipient ? { expectedHeader: v7TrialStaticHeader(genesis.body),
    author: { tenantId, purpose: 'owner-signing' as const, key: author.key },
    recipient: { tenantId, purpose: 'executor-recipient' as const, key: recipient.key },
  } : undefined;
};

const persistExpiry = (seat: V7SeatSession, head: V7LocalHead) =>
  seat.confirmExpiry(grantDeadline(head.roster, head.grant), v7GrantExpired());

const pinStatic = (directory: string, input: string, expectedId: string, clock: () => number, terminal?: V7Terminal) => withSeat(directory, clock, async (seat) => {
  const body = seat.current().record.body;
  const { identity, state } = body;
  const head = seatHead(body);
  if (state.phase !== 'executor' || !head) return v7Refused();
  const authority = staticAuthority(identity);
  if (!authority) return v7Refused();
  const wire = await readV7Bytes(input, v7MaxWireBytes);
  if (!wire.ok) return wire;
  const id = v7WireObjectId(wire.value);
  if (!id.ok) return id;
  if (id.value !== expectedId) return v7Refused();
  const authorized = authorizeV7StoredVersion(wire.value, authority);
  if (!authorized.ok) return authorized;
  if (state.staticObjectId !== null && state.staticObjectId !== id.value) return v7StaticConflict();
  const checkedAt = seat.sample();
  if (checkedAt === undefined) return seat.refuseClock();
  if (!currentGrant(head, checkedAt)) return persistExpiry(seat, head);
  const deadline = grantDeadline(head.roster, head.grant);
  if (state.staticObjectId === null) {
    const stored = await seat.saveBefore(() => ({ ok: true, value: { ...state, staticObjectId: id.value } }), deadline);
    if (!stored.ok) return stored;
  }
  const path = staticFile(seat.directory, id.value);
  const gate = grantGate(seat, head);
  const published = await publishV7SeatBytes(path, wire.value, gate, (candidate) => {
    const candidateId = v7WireObjectId(candidate);
    return candidateId.ok && candidateId.value === id.value && authorizeV7StoredVersion(candidate, authority).ok;
  });
  if (!published.ok) return published;
  return confirmV7SeatStatus(gate, () => 'static=pinned', published.value);
}, undefined, undefined, terminal);

const runApproval = (args: V7ApprovalArgs | V7AgentArgs, clock: () => number, commandDeadline?: number, terminal?: V7Terminal) =>
  withSeat(args[1], clock, (seat) => runV7ApprovalInSession(args, seat), commandDeadline, undefined, terminal);

const participant = (args: V7ExecutorArgs, clock: () => number, commandDeadline?: number, terminal?: V7Terminal) => {
  switch (args[0]) {
    case 'propose': return propose(args[1], resolve(args[2]), args[3], args[4], clock, terminal);
    case 'prove': return prove(args[1], args[2], clock, terminal);
    case 'accept': return accept(args[1], args[2], args[3], clock, { pin: args[4] }, terminal);
    case 'accept-chain': return accept(args[1], args[2], args[3], clock, { links: args[4] }, terminal);
    case 'pin-static': return pinStatic(args[1], args[2], args[3], clock, terminal);
    case 'open': return openHead(args[1], clock, terminal);
    case 'checkpoint':
    case 'backup':
    case 'verify-backup': return runV7SnapshotCommand(args, terminal);
    case 'intent':
    case 'resume-intent':
    case 'receive-intent':
    case 'receive-review':
    case 'receive-decision':
    case 'receive-receipt':
    case 'receipt-status':
    case 'receipt-outbox': return runApproval(args, clock, commandDeadline, terminal);
    case 'restore': return restore(resolve(args[1]), args[2], args[3], clock, terminal);
  }
};

export const runV7Participant = (args: V7ExecutorArgs, clock: () => number, commandDeadline?: number) => participant(args, clock, commandDeadline);

export const executeV7Participant = (args: V7ExecutorArgs, commandDeadline?: number) =>
  runV7TerminalCommand((clock, terminal) => participant(args, clock, commandDeadline, terminal));
