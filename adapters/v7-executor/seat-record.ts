import { resolve } from 'node:path';

import { v7AgentReceiptHistoryLimit, v7IntentMs, v7JobIntentSchema, v7ReceiptRecoveryDeadline } from '#core/contract/v7-approval.ts';
import { v7SeatFormat, v7SeatKind, type v7SeatSchema, type V7AgentSeat, type V7IntentExport,
  type V7SeatBody, type V7SeatIdentity, type V7SeatState } from '#core/contract/v7-seat.ts';

import { openV7Approval, verifyV7ApprovalEnvelope } from '#adapters/crypto/v7-approval-seal.ts';
import { matchesV7Coordinates, v7ApprovalAuthority, v7ApprovalCurrent, verifyV7ApprovalBinding, verifyV7Intent,
  type V7ApprovalAuthority } from '#adapters/crypto/v7-approval.ts';
import { v7Digest, v7PrivateKey, v7RecipientPurpose, v7SigningPurpose } from '#adapters/crypto/v7-credentials.ts';
import { fitsGenesis, v7Current, verifyV7Genesis } from '#adapters/crypto/v7-enrollment.ts';
import { verifyGrantPolicy } from '#adapters/crypto/v7-policy.ts';

export const maxObservationCoverageMs = 128;
const seatPin = (body: V7SeatBody) => v7Digest('executor-seat-state-pin', { kind: v7SeatKind, format: v7SeatFormat, body });
export const signingBody = (body: V7SeatBody) => ({ format: v7SeatFormat, ...body });
type SeatRecord = ReturnType<typeof v7SeatSchema.parse>;

export type V7SeatHandle = Readonly<{ record: SeatRecord; generation: number; pin: string }>;
export const handleFor = (record: SeatRecord): V7SeatHandle => ({ record, generation: record.body.generation, pin: seatPin(record.body) });

export const signingKey = ({ genesis, proposal, keys }: V7SeatIdentity) =>
  v7PrivateKey(genesis.body.tenantId, v7SigningPurpose(proposal.role), keys.signing, proposal.signing);
const recipientKey = ({ genesis, proposal, keys }: V7SeatIdentity) =>
  v7PrivateKey(genesis.body.tenantId, v7RecipientPurpose(proposal.role), keys.recipient, proposal.recipient);

type OrderCoordinates = V7IntentExport['intent']['authority'];
const matchesOrder = (coordinates: OrderCoordinates, trust: V7ApprovalAuthority) =>
  coordinates.epoch <= trust.request.epoch && matchesV7Coordinates(coordinates, coordinates.epoch === trust.request.epoch
    ? trust.request : { ...trust.request, epoch: coordinates.epoch, grant: coordinates.grant });

const validExport = ({ path, mail, intent }: V7IntentExport, trust: V7ApprovalAuthority, floor: number) =>
  resolve(path) === path && intent.issuedAt <= floor && v7Current(intent, intent.issuedAt, v7IntentMs) &&
  matchesOrder(intent.authority, trust) && (intent.authority.epoch < trust.request.epoch ||
    (intent.issuedAt >= trust.grant.body.header.issuedAt && intent.expiresAt <= trust.deadline)) &&
  verifyV7ApprovalEnvelope(mail, 'intent', trust.coordinates.tenant, { purpose: 'agent-signing', spki: trust.agent.signing }).ok;

const validAgent = ({ active, received, lastSigned }: V7AgentSeat, trust: V7ApprovalAuthority, floor: number) =>
  (!active || (validExport(active, trust, floor) && lastSigned?.intentId !== active.mail.id)) &&
  (!lastSigned || (lastSigned.signedAt <= floor && matchesOrder(lastSigned, trust))) &&
  new Set(received.map(({ digest }) => digest)).size === received.length;

const validExecutor = async ({ journal, outbox, staticObjectId }: Extract<V7SeatState, { phase: 'executor' }>,
  trust: V7ApprovalAuthority, floor: number, recipient: NonNullable<ReturnType<typeof recipientKey>>) => {
  const tenant = trust.coordinates.tenant;
  const signer = { purpose: 'executor-signing' as const, spki: trust.executor.signing };
  const outboxIds = new Set<string>();
  for (const { decisionId, receipt, deadline, binding } of outbox) {
    if (outboxIds.has(decisionId) || !matchesOrder(binding, trust) || binding.issuedAt > floor || deadline < binding.expiresAt ||
      !verifyV7ApprovalEnvelope(receipt, 'receipt', tenant, signer).ok) return false;
    outboxIds.add(decisionId);
  }
  if (!journal) return true;
  if (!staticObjectId) return false;
  const intent = await openV7Approval(journal.intent, 'intent', tenant, v7JobIntentSchema,
    { purpose: 'agent-signing', spki: trust.agent.signing }, recipient);
  if (!intent.ok || intent.value.body.issuedAt > floor || intent.value.body.job !== journal.job ||
    intent.value.body.expiresAt !== journal.expiresAt || !verifyV7Intent(intent.value, trust, intent.value.body.issuedAt).ok) return false;
  const { challenge, decision } = journal;
  if (!challenge) return decision === null;
  const { binding, mail } = challenge;
  if (binding.issuedAt > floor || !verifyV7ApprovalBinding(binding, intent.value, trust,
    { object: staticObjectId, intentId: journal.intent.id, effectDigest: binding.effectDigest }, binding.issuedAt).ok ||
    !verifyV7ApprovalEnvelope(mail, 'challenge', tenant, signer).ok) return false;
  const entry = decision && outbox.find(({ decisionId }) => decisionId === decision.id);
  const cutoff = v7ReceiptRecoveryDeadline(journal.expiresAt);
  return !decision || (verifyV7ApprovalEnvelope(decision.receipt, 'receipt', tenant, signer).ok && (entry ?
    (entry.decisionDigest === decision.recordDigest && entry.receipt.id === decision.receipt.id &&
      entry.deadline === cutoff && matchesV7Coordinates(entry.binding, binding)) : floor >= cutoff));
};

export const validBody = async (body: V7SeatBody) => {
  const { identity, generation, clockFloor, state } = body;
  const { genesis, proposal } = identity;
  const recipient = recipientKey(identity);
  if (clockFloor < genesis.body.issuedAt || !recipient || !fitsGenesis(proposal, genesis) ||
    !verifyV7Genesis(genesis, proposal.genesis, genesis.body.issuedAt)) return false;
  if (state.phase === 'proposed') return true;
  const settled = state.phase === 'agent-export' ? state.before : state;
  if (settled.phase !== proposal.role || settled.grant.body.header.issuedAt > clockFloor ||
    !(await verifyGrantPolicy(identity, settled.roster, settled.grant)).ok) return false;
  const trust = v7ApprovalAuthority(settled.roster, settled.grant);
  if (settled.phase === 'executor') return validExecutor(settled, trust, clockFloor, recipient);
  if (state.phase !== 'agent-export') return validAgent(settled, trust, clockFloor);
  const { base, before, preparedAtGeneration, target } = state;
  const preparedAt = target.preparedAt;
  return base.pin === seatPin({ identity, generation: base.generation, clockFloor: base.clockFloor, state: before }) &&
    base.generation + 1 === preparedAtGeneration && preparedAtGeneration <= generation &&
    trust.grant.body.header.issuedAt <= base.clockFloor && base.clockFloor <= clockFloor && preparedAt <= clockFloor &&
    validAgent(before, trust, base.clockFloor) && (!before.active || v7ReceiptRecoveryDeadline(before.active.intent.expiresAt) <= preparedAt) &&
    before.received.filter(({ deadline }) => deadline > preparedAt).length < v7AgentReceiptHistoryLimit &&
    v7ApprovalCurrent(trust, preparedAt) && v7Current(target.export.intent, preparedAt, v7IntentMs) &&
    matchesV7Coordinates(target.export.intent.authority, trust.request) && validExport(target.export, trust, preparedAt);
};
