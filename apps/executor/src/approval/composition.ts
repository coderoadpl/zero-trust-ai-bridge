import { resolve } from 'node:path';

import { admitV7Intent, confirmV7JournalOccupied, finishV7Decision, isV7JournalOccupied, isV7OutboxCapacity, reserveV7Decision, retainV7Receipts } from '#adapters/crypto/v7-approval-journal.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import {
  checkV7ApprovalWindow, makeV7ApprovalChallenge, matchesV7Coordinates, v7ApprovalAuthority, v7ApprovalChallengeDeadline, v7ApprovalConflict, v7ApprovalCurrent, v7ApprovalEffectDigest,
  v7ApprovalExpired, v7ApprovalInvalid, v7ApprovalNotYetValid, v7MatchesReceiptOutcome, v7Nonce, verifyV7ApprovalBinding, verifyV7Intent, type V7ApprovalAuthority,
} from '#adapters/crypto/v7-approval.ts';
import { v7Digest, v7PrivateKey, v7PublicKey, v7Sign, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { v7Current, v7Refused } from '#adapters/crypto/v7-enrollment.ts';
import { v7GrantExpired } from '#adapters/crypto/v7-policy.ts';
import { requireV7File, seatDestination, type V7UnheldDirectory } from '#adapters/crypto/v7-local-store.ts';
import { acknowledgeV7DeliveryInSession, checkV7EffectTime, acknowledgeV7AgentReceiptInSession, confirmV7AgentReceipt, confirmV7SeatStatus,
  concludeV7PolledDeliveryInSession, confirmV7OutboxRetryInSession, issueV7PreparedRead, prepareV7ScopedReadInSession, saveV7ApprovalJournalInSession, pollV7DeliveryInSession, publishV7SeatBytes, readV7PollRotationInSession, rotateV7PollPassInSession,
  readV7ScheduledInput, reportV7ScheduledFailure, sendV7MailInSession, v7DeliveryRejection, v7RejectDelivery, v7SeatInspection, v7SeatStatus, startV7PassDeadline, withV7PassSeat,
  v7PassFault, v7PassInterrupted, passed, refused, type V7EffectObservation, type V7PassAnswer, type V7PassFailure as AppError, type V7PassResult,
  type V7PolledDelivery, type V7SeatSession, type v7EffectGate } from '#adapters/v7-executor/effect-runtime.ts';
import {
  v7AgentInputSchema, v7AgentReceiptHistoryLimit, v7ApprovalDecisionSchema, v7DeviceTimeoutMs, v7ApprovalReceiptSchema, v7EffectDeadline,
  v7IntentExportSchema, v7IntentMs, v7JobIntentSchema, v7ReceiptBatchSchema, v7ReceiptRecoveryDeadline, v7ReviewMs, v7ReviewOpenSchema,
  type V7ApprovalReceipt, type V7EffectDeadline,
} from '#core/contract/v7-approval.ts';
import type { V7ExecutorArgs, V7LocalHead } from '#core/contract/v7-enrollment.ts';
import { v7MailAckSchema, v7MailboxRequestTimeoutMs, v7MailRecordSchema, v7ReceiptDispatchSchema, type V7Inbox, type V7MailRecord, type V7MailSend } from '#core/contract/v7-mailbox.ts';
import { classifyV7EffectTime, v7IsStatusReadProfile } from '#core/contract/v7-scoped-read.ts';
import { seatHead, type V7AgentSeat, type V7IntentExport, type V7PreparedSeat, type V7SeatIdentity } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

export type V7ApprovalArgs = Extract<V7ExecutorArgs, [
  'receive-intent' | 'receive-review' | 'receive-decision' | 'receipt-outbox', ...unknown[],
]>;
type ApprovalFailure = Extract<Awaited<ReturnType<V7EffectObservation>>, { ok: false }>;

type ReceiptBatch = ReturnType<typeof v7ReceiptBatchSchema.parse>;
type PassExchange = { readonly inbound?: V7PolledDelivery; reply?: V7MailSend; batch?: ReceiptBatch };
type ApprovalIo = {
  exchange?: PassExchange;
  seat: V7SeatSession;
};

const runApproval = async (args: V7ApprovalArgs, device: V7SeatIdentity, head: V7LocalHead, io: ApprovalIo) => {
  const [command] = args;
  const trust = v7ApprovalAuthority(head.roster, head.grant);
  const { tenant } = trust.coordinates;
  const { proposal, keys } = device;
  const currentBefore = async (deadline: V7EffectDeadline) => {
    const checked = checkV7EffectTime(io.seat.sample(), deadline);
    return checked.ok || checked.error.code !== 'credential_expired' ? checked : io.seat.confirmExpiry(deadline, v7ApprovalExpired());
  };
  const current = () => currentBefore(v7EffectDeadline(trust.deadline));
  const observed = checkV7EffectTime(io.seat.sample(), v7EffectDeadline());
  if (!observed.ok) return observed;
  const now = observed.value;
  const effectGate = (deadline: V7EffectDeadline, refuse?: Parameters<typeof v7EffectGate>[3]) => io.seat.gate(deadline, refuse);
  if (command === 'receipt-outbox') {
    if (proposal.role !== 'executor') return v7Refused();
    const exportBatch = async (at: number): Promise<Awaited<ReturnType<typeof v7SeatStatus>> | ApprovalFailure> => {
      const retained = retainV7Receipts(head.receiptOutbox, head.approvalJournal, at);
      if (!retained.ok) return retained;
      const included = retained.value.filter(({ decisionId }) => decisionId !== args[3]);
      const batch = v7ReceiptBatchSchema.parse({ format: 7, receipts: included.map(({ receipt, deadline }) => ({ format: 7, receipt, deadline })) });
      const deadline = v7EffectDeadline(...included.map((entry) => entry.deadline));
      const passed: { at?: number } = {};
      const gate = effectGate(deadline, { expire: (actual) => {
        passed.at = actual;
        return v7ApprovalExpired();
      } });
      const { exchange } = io;
      if (exchange) {
        const covered = await gate(() => undefined);
        if (!covered.ok) return passed.at === undefined ? covered : exportBatch(passed.at);
        const confirmed = await confirmV7SeatStatus(io.seat.resultGate(deadline), () => `receipts=${batch.receipts.length}`);
        if (confirmed.ok) exchange.batch = batch;
        return confirmed;
      }
      const published = await publishV7SeatBytes(args[2], v7CanonicalBytes(batch), gate);
      if (published.ok) return confirmV7SeatStatus(io.seat.resultGate(deadline), () => `receipts=${batch.receipts.length}`, published.value);
      return passed.at === undefined ? published : exportBatch(passed.at);
    };
    return exportBatch(now);
  }
  const active = v7ApprovalCurrent(trust, now);
  if (!active && command !== 'receive-decision') return io.seat.confirmExpiry(v7EffectDeadline(trust.deadline), v7ApprovalExpired());
  if (proposal.role !== 'executor') return v7Refused();
  const { exchange } = io;
  const inbound = exchange?.inbound ? { ok: true, value: exchange.inbound.record } as const : await requireV7File(args[2], v7MailRecordSchema);
  if (!inbound.ok) return inbound;
  const delivery = inbound.value;
  const rejectDelivery = async (failure: ApprovalFailure) => {
    const rejected = await io.seat.resultGate(v7EffectDeadline())((permit) => v7RejectDelivery(permit, exchange?.inbound ?? delivery, failure));
    return rejected.ok ? rejected.value : rejected;
  };
  const output = async (path: string, record: V7MailRecord, deadline: V7EffectDeadline) => {
    if (exchange) {
      const confirmed = await confirmV7SeatStatus(io.seat.resultGate(deadline), () => `${record.kind}=${record.id}`);
      if (confirmed.ok) exchange.reply = record;
      return confirmed;
    }
    const gate = effectGate(deadline);
    const published = await publishV7SeatBytes(path, v7CanonicalBytes(record), gate);
    return published.ok ? confirmV7SeatStatus(io.seat.resultGate(deadline), () => `${record.kind}=${record.id}`, published.value) : published;
  };
  const outputReceipt = async (record: V7MailRecord, deadline: number) => {
    if (command !== 'receive-decision') return v7ApprovalInvalid();
    const payload = args[4] === 'dispatch' ? v7ReceiptDispatchSchema.parse({ format: 7, receipt: record, deadline }) : record;
    const cutoff = { observed: false };
    const effectDeadline = v7EffectDeadline(deadline);
    const gate = effectGate(effectDeadline, { expire: () => {
      cutoff.observed = true;
      return v7ApprovalExpired();
    } });
    if (exchange) {
      const covered = await gate(() => undefined);
      if (cutoff.observed) return rejectDelivery(v7ApprovalExpired());
      if (!covered.ok) return covered;
      const confirmed = await confirmV7SeatStatus(io.seat.resultGate(effectDeadline), () => `receipt=${record.id}`);
      if (confirmed.ok) exchange.reply = payload;
      return confirmed;
    }
    const published = await publishV7SeatBytes(args[3], v7CanonicalBytes(payload), gate);
    if (cutoff.observed) return rejectDelivery(v7ApprovalExpired());
    return published.ok ? confirmV7SeatStatus(io.seat.resultGate(effectDeadline), () => `receipt=${record.id}`, published.value) : published;
  };
  const recordDigest = command === 'receive-decision' ? v7Digest('received-decision', delivery) : undefined;
  if (command === 'receive-decision') {
    const historical = head.receiptOutbox?.find(({ decisionId, binding }) => decisionId === delivery.id && binding.epoch < trust.request.epoch);
    if (historical) {
      if (historical.decisionDigest !== recordDigest) return rejectDelivery(v7ApprovalInvalid());
      return outputReceipt(historical.receipt, historical.deadline);
    }
  }
  if (!active && !head.approvalJournal?.decision) return io.seat.confirmExpiry(v7EffectDeadline(trust.deadline), v7ApprovalExpired());
  if (!head.staticObjectId) return v7Refused();
  const object = head.staticObjectId;
  const signer = v7PrivateKey(tenant, 'executor-signing', keys.signing, proposal.signing);
  const recipient = v7PrivateKey(tenant, 'executor-recipient', keys.recipient, proposal.recipient);
  if (!signer || !recipient) return v7Refused();
  const agentSigner = { purpose: 'agent-signing' as const, spki: trust.agent.signing };
  const ownerSigner = { purpose: 'owner-signing' as const, spki: trust.genesis.signing };
  const openIntent = (record: V7MailRecord) => openV7Approval(record, 'intent', tenant, v7JobIntentSchema, agentSigner, recipient);
  const journal = head.approvalJournal;
  if (command === 'receive-intent') {
    const intent = await openIntent(delivery);
    if (!intent.ok) return rejectDelivery(intent);
    const observation = await current();
    if (!observation.ok) return observation;
    const acceptedAt = observation.value;
    const valid = verifyV7Intent(intent.value, trust, acceptedAt);
    if (!valid.ok) return valid.error.code === 'conflict' ? valid : rejectDelivery(valid);
    const { job, expiresAt } = intent.value.body;
    const admission = (at: number) => admitV7Intent(journal, delivery, job, expiresAt, at);
    const admitted = admission(acceptedAt);
    const deadline = v7EffectDeadline(expiresAt, trust.deadline);
    if (!admitted.ok) {
      const occupied = await io.seat.resultGate(deadline)((permit, actual) => {
        const checked = admission(actual);
        return checked.ok ? v7ApprovalConflict('Local approval lane changed while confirming occupancy') : confirmV7JournalOccupied(permit, checked.error);
      });
      return occupied.ok ? occupied.value : occupied;
    }
    if (admitted.value !== journal) {
      const stored = await saveV7ApprovalJournalInSession(io.seat, admitted.value, undefined, deadline);
      if (!stored.ok) return stored;
    }
    const pending = await io.seat.resultGate(deadline)((permit) => v7SeatStatus(permit, `pending=${delivery.id}`));
    return pending.ok ? pending.value : pending;
  }
  if (command === 'receive-review') {
    if (!journal) return v7ApprovalInvalid();
    const review = await openV7Approval(delivery, 'review-open', tenant, v7ReviewOpenSchema, ownerSigner, recipient);
    if (!review.ok) return rejectDelivery(review);
    const opening = await current();
    if (!opening.ok) return opening;
    const reviewTime = opening.value;
    if (!matchesV7Coordinates(review.value, trust.coordinates)) return rejectDelivery(v7ApprovalInvalid());
    if (review.value.intentId !== journal.intent.id) return v7ApprovalInvalid();
    if (journal.decision) return rejectDelivery(v7ApprovalInvalid());
    const window = checkV7ApprovalWindow(review.value, reviewTime, v7ReviewMs, trust.deadline);
    if (!window.ok) return window.error.code === 'conflict' ? window : rejectDelivery(window);
    const intent = await openIntent(journal.intent);
    if (!intent.ok) return intent;
    const prepared = await prepareV7ScopedReadInSession(io.seat, object);
    if (!prepared) return v7ApprovalInvalid();
    const issuance = await current();
    if (!issuance.ok) return issuance;
    const issuedAt = issuance.value;
    if (!v7Current(review.value, issuedAt, v7ReviewMs)) return rejectDelivery(v7ApprovalExpired());
    const valid = verifyV7Intent(intent.value, trust, issuedAt);
    if (!valid.ok) return rejectDelivery(valid);
    const challengeDeadline = (expiresAt: number) => v7ApprovalChallengeDeadline(trust, journal.expiresAt, review.value.expiresAt, expiresAt);
    const effectDigest = v7ApprovalEffectDigest({ ...trust.effect, peer: prepared.identity });
    if (journal.challenge && classifyV7EffectTime(issuedAt, v7EffectDeadline(journal.challenge.binding.expiresAt)) === 'covered') {
      const sameEffect = journal.challenge.binding.effectDigest === effectDigest;
      if (journal.challenge.binding.reviewId === delivery.id) {
        return sameEffect ? output(args[3], journal.challenge.mail, challengeDeadline(journal.challenge.binding.expiresAt)) : v7ApprovalInvalid();
      }
      if (sameEffect) return v7ApprovalInvalid();
    }
    const challenge = makeV7ApprovalChallenge(trust, intent.value, object, journal.intent.id, delivery.id, issuedAt, prepared.identity);
    const reviewer = v7PublicKey(tenant, 'owner-review', trust.genesis.recipient);
    if (!reviewer) return v7Refused();
    const mail = await sealV7Approval('challenge', tenant, challenge, signer, reviewer);
    const deadline = challengeDeadline(challenge.binding.expiresAt);
    const accepted = await currentBefore(deadline);
    if (!accepted.ok) return accepted;
    const stored = await saveV7ApprovalJournalInSession(io.seat, { ...journal, challenge: { binding: challenge.binding, mail } }, undefined, deadline);
    return stored.ok ? output(args[3], mail, deadline) : stored;
  }
  const decision = await openV7Approval(delivery, 'decision', tenant, v7ApprovalDecisionSchema, ownerSigner, recipient);
  if (!decision.ok) return rejectDelivery(decision);
  if (!matchesV7Coordinates(decision.value.binding, trust.request)) return rejectDelivery(v7ApprovalInvalid());
  if (!journal || recordDigest === undefined) return v7ApprovalInvalid();
  const { binding, challengeId, decidedAt } = decision.value;
  if (!journal.challenge) return v7ApprovalInvalid();
  if (challengeId !== journal.challenge.mail.id ||
    v7Digest('approval-binding', binding) !== v7Digest('approval-binding', journal.challenge.binding)) return rejectDelivery(v7ApprovalInvalid());
  if (journal.decision && (journal.decision.id !== delivery.id || journal.decision.recordDigest !== recordDigest)) {
    return rejectDelivery(v7IsStatusReadProfile(trust.profileId) ? v7ApprovalConflict('A different v7 decision was already recorded') : v7ApprovalInvalid());
  }
  const intent = await openIntent(journal.intent);
  if (!intent.ok) return intent;
  const checked = checkV7EffectTime(io.seat.sample(), v7EffectDeadline());
  if (!checked.ok) return checked;
  const checkedAt = checked.value;
  const expected = { object, intentId: journal.intent.id, effectDigest: journal.challenge.binding.effectDigest };
  if (!verifyV7ApprovalBinding(binding, intent.value, trust, expected, decidedAt).ok || !v7ApprovalCurrent(trust, decidedAt)) {
    return rejectDelivery(v7ApprovalInvalid());
  }
  if (decidedAt > checkedAt) return v7ApprovalNotYetValid();
  if (!journal.decision) {
    const approved = checkV7ApprovalWindow(binding, checkedAt, v7ReviewMs, trust.deadline);
    if (!approved.ok) return rejectDelivery(approved);
  }
  const deadline = v7ReceiptRecoveryDeadline(journal.expiresAt);
  if (journal.decision) return outputReceipt(journal.decision.receipt, deadline);
  if (!v7ApprovalCurrent(trust, checkedAt)) return io.seat.confirmExpiry(v7EffectDeadline(trust.deadline), v7ApprovalExpired());
  const reply = v7PublicKey(tenant, 'agent-reply', trust.agent.recipient);
  if (!reply || reply.kid !== binding.reply) return v7Refused();
  const receipt = (outcome: V7ApprovalReceipt['outcome'], signedAt: number) =>
    v7MatchesReceiptOutcome(intent.value.body.profile, outcome) ? sealV7Approval('receipt', tenant, {
      ...trust.request, job: binding.job, intentId: binding.intentId, intentDigest: v7SignedDigest(intent.value),
      decisionId: delivery.id, sequence: 1, previous: null, signedAt, outcome,
    }, signer, reply) : undefined;
  const approve = decision.value.decision === 'approve';
  const fallback = await receipt({ status: approve ? 'uncertain_outcome' : 'denied' }, checkedAt);
  if (!fallback) return v7ApprovalInvalid();
  const prepared = approve ? await prepareV7ScopedReadInSession(io.seat, object) : undefined;
  if (approve && !prepared) return v7ApprovalInvalid();
  if (prepared && v7ApprovalEffectDigest({ ...trust.effect, peer: prepared.identity }) !== binding.effectDigest) {
    return rejectDelivery(v7ApprovalInvalid());
  }
  const approvalDeadline = v7EffectDeadline(binding.expiresAt, trust.deadline, intent.value.body.expiresAt);
  const reservation = await currentBefore(approvalDeadline);
  if (!reservation.ok) return reservation;
  const reservedAt = reservation.value;
  const reserved = reserveV7Decision(journal, { id: delivery.id, recordDigest, phase: approve ? 'reserved' : 'denied', receipt: fallback });
  if (!reserved.ok) return reserved;
  const capacityAt = (at: number) => retainV7Receipts(head.receiptOutbox, reserved.value, at);
  const outbox = capacityAt(reservedAt);
  if (!outbox.ok) {
    if (!isV7OutboxCapacity(outbox.error)) return outbox;
    const confirmed = await io.seat.resultGate(approvalDeadline)((_, actual) => {
      const checked = capacityAt(actual);
      return checked.ok ? v7ApprovalConflict('Local receipt outbox changed while confirming capacity') : checked;
    });
    return confirmed.ok ? confirmed.value : confirmed;
  }
  const stored = await saveV7ApprovalJournalInSession(io.seat, reserved.value, outbox.value, approvalDeadline);
  if (!stored.ok) return stored;
  if (!prepared) return outputReceipt(fallback, deadline);
  const read = await issueV7PreparedRead(prepared, io.seat, { id: delivery.id, digest: recordDigest }, approvalDeadline);
  if (!read.ok) return read;
  if (read.value.kind === 'fallback') return outputReceipt(fallback, deadline);
  const { outcome } = read.value;
  const completion = checkV7EffectTime(io.seat.sample(), approvalDeadline);
  if (!completion.ok) return completion.error.code === 'credential_expired' ? outputReceipt(fallback, deadline) : completion;
  const completedAt = completion.value;
  const completed = await receipt(outcome, completedAt);
  if (!completed) return outputReceipt(fallback, deadline);
  const finished = finishV7Decision(reserved.value, delivery.id, completed);
  if (!finished.ok) return finished;
  const receipts = retainV7Receipts(outbox.value, finished.value, completedAt);
  if (!receipts.ok) return receipts;
  const committed = await saveV7ApprovalJournalInSession(io.seat, finished.value, receipts.value, approvalDeadline);
  if (committed.ok) return outputReceipt(completed, deadline);
  return committed.error.code === 'credential_expired' ? outputReceipt(fallback, deadline) : committed;
};

export type V7AgentArgs = Extract<V7ExecutorArgs, ['intent' | 'resume-intent' | 'receive-receipt' | 'receipt-status', ...unknown[]]>;
type AgentState = V7AgentSeat | V7PreparedSeat;
const beforeOf = (state: AgentState) => state.phase === 'agent' ? state : state.before;
const exportOf = (state: AgentState) => state.phase === 'agent' ? state.active : state.target.export;
const cutoff = ({ intent }: V7IntentExport) => v7ReceiptRecoveryDeadline(intent.expiresAt);
const historyFull = () => v7ApprovalConflict('Local v7 receipt retransmission history is full');
const awaiting = () => v7ApprovalConflict('Local v7 intent is awaiting a signed receipt');

const publish = async (state: AgentState, order: V7IntentExport, seat: V7SeatSession, fresh: boolean) => {
  const guard = { matched: false };
  const written = await publishV7SeatBytes(order.path, v7CanonicalBytes(order.mail), (issue) => seat.gate(v7EffectDeadline(order.intent.expiresAt))((permit, actual) => {
    guard.matched = true;
    return issue(permit, actual);
  }));
  if (!written.ok) {
    if (!guard.matched || !fresh || state.phase !== 'agent-export' || written.error.details !== 'output-collision') return written;
    const canceled = await seat.save(state.before);
    return canceled.ok ? written : canceled;
  }
  if (state.phase === 'agent-export') {
    const committed = await seat.saveBefore(() => ({ ok: true, value: { ...state.before, active: order,
      received: state.before.received.filter(({ deadline }) => deadline > state.target.preparedAt) } }), v7EffectDeadline(cutoff(order)), written.value);
    if (!committed.ok) return committed;
  }
  return confirmV7SeatStatus(seat.gate(v7EffectDeadline(order.intent.expiresAt)), () => `intent=${order.mail.id}`, written.value);
};

const newOrder = async (state: AgentState, identity: V7SeatIdentity, trust: V7ApprovalAuthority, seat: V7SeatSession,
  params: { path: string; inputDigest: string; purpose: string; now: number }) => {
  const before = beforeOf(state);
  if (before.received.filter(({ deadline }) => deadline > params.now).length >= v7AgentReceiptHistoryLimit) return historyFull();
  if (state.phase === 'agent-export') {
    const retired = await seat.save({ ...before, active: null });
    if (!retired.ok) return retired;
  }
  const { proposal, keys } = identity;
  const { tenant } = trust.coordinates;
  const signer = v7PrivateKey(tenant, 'agent-signing', keys.signing, proposal.signing);
  const executor = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
  if (!signer || !executor || executor.kid !== trust.grant.body.header.executorRecipient) return v7Refused();
  const intent = v7Sign('job-intent', tenant, { ...trust.request, job: v7Nonce(), purpose: params.purpose,
    ...trust.operation,
    issuedAt: params.now, expiresAt: v7EffectDeadline(trust.deadline, params.now + v7IntentMs).at }, signer);
  const mail = await sealV7Approval('intent', tenant, intent, signer, executor);
  const deadline = v7EffectDeadline(trust.deadline, intent.body.expiresAt);
  const checked = checkV7EffectTime(seat.sample(), deadline);
  if (!checked.ok) return seat.refuseClock(() => checked);
  const preparedAt = checked.value;
  const order = v7IntentExportSchema.safeParse({ path: params.path, mail, inputDigest: params.inputDigest, intent: { job: intent.body.job,
    digest: v7SignedDigest(intent), issuedAt: intent.body.issuedAt, expiresAt: intent.body.expiresAt, authority: trust.request } });
  if (!order.success) return v7ApprovalInvalid();
  const stored = await seat.saveBefore((actual, { pin, generation, record }) => {
    if (record.body.state.phase !== 'agent') return v7ApprovalInvalid();
    const prior = record.body.state;
    if (prior.received.filter(({ deadline }) => deadline > actual).length >= v7AgentReceiptHistoryLimit) return historyFull();
    const prepared: V7PreparedSeat = { phase: 'agent-export', before: prior, base: { pin, generation, clockFloor: record.body.clockFloor },
      preparedAtGeneration: generation + 1, target: { export: order.data, preparedAt } };
    return { ok: true, value: prepared };
  }, deadline);
  if (!stored.ok) return stored;
  const { state: prepared } = stored.value.record.body;
  return prepared.phase === 'agent-export' ? publish(prepared, order.data, seat, true) : v7ApprovalInvalid();
};

const matchesAgentReceipt = (receipt: V7ApprovalReceipt, { intent, mail }: V7IntentExport) =>
  receipt.intentId === mail.id && receipt.job === intent.job && receipt.intentDigest === intent.digest &&
  receipt.signedAt >= intent.issuedAt && receipt.signedAt < intent.expiresAt && matchesV7Coordinates(receipt, intent.authority) &&
  v7MatchesReceiptOutcome(intent.authority.profile, receipt.outcome);

const receiveSeatReceipt = async (input: string | V7MailRecord, identity: V7SeatIdentity, state: AgentState, trust: V7ApprovalAuthority, seat: V7SeatSession) => {
  const record = typeof input === 'string' ? await requireV7File(input, v7MailRecordSchema) : { ok: true, value: input } as const;
  if (!record.ok) return record;
  const before = beforeOf(state);
  const digest = v7Digest('received-receipt', record.value);
  const exact = before.received.find((entry) => entry.digest === digest);
  if (exact) {
    const duplicate = await seat.gate(v7EffectDeadline(exact.deadline))((permit) => v7SeatStatus(permit, 'receipt=duplicate'));
    return duplicate.ok ? duplicate.value : duplicate;
  }
  const candidate = exportOf(state);
  const { tenant } = trust.coordinates;
  const recipient = v7PrivateKey(tenant, 'agent-reply', identity.keys.recipient, identity.proposal.recipient);
  if (!recipient) return v7Refused();
  const opened = await openV7Approval(record.value, 'receipt', tenant, v7ApprovalReceiptSchema,
    { purpose: 'executor-signing', spki: trust.executor.signing }, recipient);
  if (!opened.ok) return opened;
  const receipt = opened.value;
  if (!candidate) return before.lastSigned?.intentId === receipt.intentId ? v7ApprovalInvalid() : v7Refused();
  if (recipient.kid !== candidate.intent.authority.reply) return v7Refused();
  const { authority } = candidate.intent;
  const historical = authority.epoch < trust.request.epoch;
  if (!matchesAgentReceipt(receipt, candidate) ||
    (!historical && (!matchesV7Coordinates(authority, trust.request) || !v7ApprovalCurrent(trust, receipt.signedAt))) ||
    (before.lastSigned && receipt.signedAt < before.lastSigned.signedAt)) return v7ApprovalInvalid();
  const deadline = v7EffectDeadline(cutoff(candidate));
  const openedAt = checkV7EffectTime(seat.sample(), deadline);
  if (!openedAt.ok) return seat.refuseClock(() => openedAt);
  const checked = checkV7EffectTime(seat.sample(), deadline);
  if (!checked.ok) return seat.refuseClock(() => checked);
  if (receipt.signedAt > checked.value) return seat.refuseClock();
  const proofDeadline = v7ReceiptRecoveryDeadline(cutoff(candidate));
  const saved = await seat.saveBefore((actual) => {
    const retained = before.received.filter(({ deadline }) => deadline > actual);
    if (retained.length >= v7AgentReceiptHistoryLimit) return historyFull();
    return { ok: true, value: { ...before, active: null, lastSigned: receipt, received: [...retained, { digest, deadline: proofDeadline }] } };
  }, deadline);
  if (!saved.ok) return saved;
  const acknowledged = await seat.gate(v7EffectDeadline(proofDeadline))((permit) => v7SeatStatus(permit, `receipt=${receipt.outcome.status}`));
  return acknowledged.ok ? acknowledged.value : acknowledged;
};

const runV7Agent = async (args: V7AgentArgs, seat: V7SeatSession) => {
  const { identity, state } = seat.current().record.body;
  if (state.phase !== 'agent' && state.phase !== 'agent-export') return v7Refused();
  const before = beforeOf(state);
  if (args[0] === 'receipt-status') {
    const receipt = before.lastSigned;
    return v7SeatInspection(seat, JSON.stringify({ executorConnectivity: 'unknown', lastSigned: receipt ? {
      intentId: receipt.intentId, at: receipt.signedAt, outcome: receipt.outcome,
    } : null }));
  }
  const trust = v7ApprovalAuthority(before.roster, before.grant);
  if (args[0] === 'receive-receipt') return receiveSeatReceipt(args[2], identity, state, trust, seat);
  const rawPath = resolve(args[0] === 'intent' ? args[3] : args[2]);
  if (rawPath.length > 4096) return v7ApprovalInvalid();
  const output = await seatDestination(seat.directory, rawPath, 'exchange');
  if (!output.ok) return output;
  const order = exportOf(state);
  if (args[0] === 'resume-intent' && order && output.value !== order.path) return awaiting();
  const now = seat.sample();
  if (now === undefined) return seat.refuseClock();
  if (args[0] === 'intent') {
    const current = checkV7EffectTime(now, v7EffectDeadline(trust.deadline));
    if (!current.ok) return seat.refuseClock(() => current);
  }
  const input = args[0] === 'intent' ? await requireV7File(args[2], v7AgentInputSchema) : undefined;
  if (input && !input.ok) return input;
  const inputDigest = input && v7Digest('agent-intent-input', input.value);
  const checkedAt = seat.sample();
  if (checkedAt === undefined) return seat.refuseClock();
  if (order && classifyV7EffectTime(checkedAt, v7EffectDeadline(cutoff(order))) === 'covered') {
    if (output.value !== order.path || (inputDigest && inputDigest !== order.inputDigest)) return awaiting();
    const current = checkV7EffectTime(checkedAt, v7EffectDeadline(order.intent.expiresAt));
    if (!current.ok) return seat.refuseClock(() => current);
    return publish(state, order, seat, false);
  }
  if (!input || inputDigest === undefined) {
    if (order) {
      const retired = await seat.save({ ...before, active: null });
      if (!retired.ok) return retired;
    }
    return awaiting();
  }
  const current = checkV7EffectTime(checkedAt, v7EffectDeadline(trust.deadline));
  if (!current.ok) return seat.refuseClock(() => current);
  return newOrder(state, identity, trust, seat, { path: output.value, inputDigest, purpose: input.value.purpose, now: checkedAt });
};

const grantDeadline = (head: V7LocalHead) => v7EffectDeadline(v7ApprovalAuthority(head.roster, head.grant).deadline);

const approveInSession = async (args: V7ApprovalArgs | V7AgentArgs, seat: V7SeatSession, exchange?: PassExchange) => {
  const body = seat.current().record.body;
  const { identity, state } = body;
  if (args[0] === 'intent' || args[0] === 'resume-intent' || args[0] === 'receive-receipt' || args[0] === 'receipt-status') {
    return runV7Agent(args, seat);
  }
  const head = seatHead(body);
  if (state.phase !== 'executor' || !head) return v7Refused();
  const now = seat.sample();
  if (now === undefined) return seat.refuseClock();
  if (!v7ApprovalCurrent(v7ApprovalAuthority(head.roster, head.grant), now) && args[0] !== 'receive-decision' && args[0] !== 'receipt-outbox') {
    return seat.confirmExpiry(grantDeadline(head), v7GrantExpired());
  }
  return runApproval(args, identity, head, { ...(exchange ? { exchange } : {}), seat });
};

export const runV7ApprovalInSession = (args: V7ApprovalArgs | V7AgentArgs, seat: V7SeatSession) => approveInSession(args, seat);

const evaluatePassCommand = async (args: V7ApprovalArgs, seat: V7SeatSession, exchange: PassExchange) => {
  const device = seat.startDeviceCommand();
  try {
    const result = await approveInSession(args, seat, exchange);
    return await device.finish(result);
  } finally { device.close(); }
};

const passLanes = [
  { inbox: 'intents', command: 'receive-intent', reply: null },
  { inbox: 'review-opens', command: 'receive-review', reply: 'challenges' },
  { inbox: 'decisions', command: 'receive-decision', reply: 'receipts' },
] as const satisfies readonly { inbox: V7Inbox; command: string; reply: V7Inbox | null }[];
type PassLane = typeof passLanes[number];
type RelayLink = Parameters<typeof pollV7DeliveryInSession>[1];
type PassResult<T> = V7PassResult<T>;
const seatRefusal = (error: AppError): PassResult<never> => ({ ok: false, error, scope: 'seat' });
const budgetRefusal = () => refused(v7PassInterrupted('V7 poll budget exhausted'));
const custodyRefusal = (error: AppError, seatUnconfirmed: boolean) => seatUnconfirmed ? seatRefusal(error) : refused(error);
const gateFailure = (lane: PassLane, effect: 'send' | 'ack', failure: AppError) =>
  custodyRefusal(v7PassInterrupted(`V7 custody did not authorize ${lane.inbox} ${effect} (${failure.code})`), failure.code !== 'credential_expired');

const laneArgs = (lane: PassLane, directory: string): V7ApprovalArgs => {
  switch (lane.command) {
    case 'receive-intent': return [lane.command, directory, directory];
    case 'receive-review': return [lane.command, directory, directory, directory];
    case 'receive-decision': return [lane.command, directory, directory, directory, 'dispatch'];
  }
};

const shownReply = (reply: V7MailSend) => 'receipt' in reply ? reply.receipt : reply;

const evaluationRefusal = (lane: PassLane, failure: AppError) => {
  const disposition = isV7OutboxCapacity(failure) ? 'outbox-capacity' : isV7JournalOccupied(failure) ? 'journal-occupied'
    : failure.details === 'delivery-deferred' ? 'deferred' : undefined;
  const fullOutbox = disposition === 'outbox-capacity' && failure.code === 'conflict' && lane.inbox === 'decisions';
  const seatUnconfirmed = failure.code === 'internal' || (failure.code === 'conflict' && disposition !== 'deferred') ||
    (failure.code === 'approval_invalid' && disposition === undefined && failure.details === 're-enroll');
  return custodyRefusal(v7PassInterrupted(`V7 custody did not confirm ${lane.inbox} delivery (${failure.code})`), seatUnconfirmed && !fullOutbox);
};

type Concluded = Extract<Awaited<ReturnType<typeof concludeV7PolledDeliveryInSession>>, { ok: true }>['value'];
type Settled = { kind: 'occupied' } | ({ kind: 'settled'; reply?: V7MailSend } & Concluded);

export const settleV7PolledDeliveryInSession = async (seat: V7SeatSession, handle: V7PolledDelivery): Promise<PassResult<Settled>> => {
  const lane = passLanes.find(({ inbox }) => inbox === handle.inbox);
  if (!lane) return seatRefusal(v7PassFault('V7 delivery lane is not served by the pass'));
  const { record } = handle;
  const exchange: PassExchange = { inbound: handle };
  const evaluated = await evaluatePassCommand(laneArgs(lane, seat.directory), seat, exchange);
  if (!evaluated.ok) {
    const failure = evaluated.error;
    if (isV7JournalOccupied(failure) && failure.code === 'conflict' && lane.inbox === 'intents') return passed({ kind: 'occupied' });
    if (!v7DeliveryRejection(failure)) return evaluationRefusal(lane, failure);
    const concluded = await concludeV7PolledDeliveryInSession(seat, handle, { kind: 'rejected', refusal: failure });
    return concluded.ok ? passed({ kind: 'settled', ...concluded.value }) : gateFailure(lane, 'ack', concluded.error);
  }
  const status = evaluated.value;
  const { reply } = exchange;
  const confirmed = typeof status === 'string' && (lane.reply === null ? reply === undefined && status === `pending=${record.id}`
    : reply !== undefined && status === `${shownReply(reply).kind}=${shownReply(reply).id}`);
  if (!confirmed) return seatRefusal(v7PassFault('Unconfirmed v7 custody reply'));
  const concluded = await concludeV7PolledDeliveryInSession(seat, handle, reply ? { kind: 'accepted', reply } : { kind: 'accepted' });
  if (!concluded.ok) return gateFailure(lane, reply ? 'send' : 'ack', concluded.error);
  return passed({ kind: 'settled', ...concluded.value, ...(reply ? { reply } : {}) });
};

type PassState = { excludedDecision?: string };
type Admit = (worstCase: number) => boolean;

const passLane = async (seat: V7SeatSession, link: RelayLink, lane: PassLane, pass: PassState, admit: Admit): Promise<PassResult<number>> => {
  const polled = await pollV7DeliveryInSession(seat, link, lane.inbox);
  if (!polled.ok) return seatRefusal(polled.error);
  if (!polled.value.ok || polled.value.value === null) return polled.value.ok ? passed(0) : polled.value;
  const handle = polled.value.value;
  const unconfirmed = <T>(result: PassResult<T>) => {
    if (!result.ok && lane.inbox === 'decisions') pass.excludedDecision = handle.record.id;
    return result;
  };
  if (!admit(v7DeviceTimeoutMs)) return unconfirmed(budgetRefusal());
  const settled = unconfirmed(await settleV7PolledDeliveryInSession(seat, handle));
  if (!settled.ok || settled.value.kind === 'occupied') return settled.ok ? passed(0) : settled;
  const { outcome, reply, deadline } = settled.value;
  if (reply && lane.reply !== null) {
    if (!admit(v7MailboxRequestTimeoutMs)) return budgetRefusal();
    const sent = await sendV7MailInSession(seat, link, lane.reply, reply, deadline);
    if (!sent.ok) return unconfirmed(gateFailure(lane, 'send', sent.error));
    if (!sent.value.ok && !(lane.reply === 'receipts' && sent.value.error.code === 'credential_expired')) return sent.value;
  }
  if (!admit(v7MailboxRequestTimeoutMs)) return budgetRefusal();
  const acknowledged = await acknowledgeV7DeliveryInSession(seat, link, handle, outcome);
  if (!acknowledged.ok) return unconfirmed(gateFailure(lane, 'ack', acknowledged.error));
  return acknowledged.value.ok ? passed(1) : acknowledged.value;
};

const passRetries = async (seat: V7SeatSession, link: RelayLink, exclude: string | undefined, admit: Admit): Promise<PassResult<undefined>> => {
  if (!admit(v7DeviceTimeoutMs)) return budgetRefusal();
  const exchange: PassExchange = {};
  const { directory } = seat;
  const exported = await evaluatePassCommand(exclude === undefined ? ['receipt-outbox', directory, directory] : ['receipt-outbox', directory, directory, exclude], seat, exchange);
  const { batch } = exchange;
  if (!exported.ok || !batch) return seatRefusal(v7PassInterrupted('V7 custody outbox unavailable'));
  if (exported.value !== `receipts=${batch.receipts.length}`) return seatRefusal(v7PassFault('Unconfirmed v7 custody outbox'));
  let deferred: AppError | undefined;
  for (const receipt of batch.receipts) {
    if (!admit(v7MailboxRequestTimeoutMs)) return deferred ? refused(deferred) : budgetRefusal();
    const deadline = confirmV7OutboxRetryInSession(seat, receipt);
    const sent = deadline.ok ? await sendV7MailInSession(seat, link, 'receipts', receipt, deadline.value) : deadline;
    if (!sent.ok) {
      if (sent.error.code === 'credential_expired') continue;
      return seatRefusal(v7PassInterrupted(`V7 custody did not authorize outbox send (${sent.error.code})`));
    }
    if (!sent.value.ok && sent.value.error.code !== 'credential_expired') deferred ??= sent.value.error;
  }
  return deferred ? refused(deferred) : passed(undefined);
};

const passUnits = [...passLanes, 'retries'] as const;

const pollInSession = async (seat: V7SeatSession, link: RelayLink): Promise<V7PassAnswer<number>> => {
  const rotation = readV7PollRotationInSession(seat);
  if (!rotation.ok) return rotation;
  const first = rotation.value;
  const order = [...passUnits.entries()];
  let acknowledged = 0;
  let deferred: AppError | undefined;
  let starved: number | undefined;
  const pass: PassState = {};
  for (const [index, unit] of [...order.slice(first), ...order.slice(0, first)]) {
    const unitBudget = { refused: false };
    const admit: Admit = (worstCase) => {
      const admitted = seat.admits(worstCase);
      unitBudget.refused ||= !admitted;
      return admitted;
    };
    if (unit === 'retries') {
      const retried = await passRetries(seat, link, pass.excludedDecision, admit);
      if ('scope' in retried) return refused(retried.error);
      if (!retried.ok) deferred ??= retried.error;
    } else if (!admit(v7MailboxRequestTimeoutMs)) {
      deferred ??= budgetRefusal().error;
    } else {
      const result = await passLane(seat, link, unit, pass, admit);
      if ('scope' in result) return refused(result.error);
      if (result.ok) acknowledged += result.value;
      else deferred ??= result.error;
    }
    if (unitBudget.refused) starved ??= index;
  }
  if (starved !== undefined && starved !== first) {
    const rotated = await rotateV7PollPassInSession(seat, starved);
    if (!rotated.ok) return rotated;
  }
  if (deferred) return refused(deferred);
  const emitted = await seat.emitTerminal(`deliveries=${acknowledged}\n`);
  return emitted.ok ? passed(acknowledged) : emitted;
};

const runPollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, deadline?: number) =>
  withV7PassSeat<number, D>(directory, (seat) => pollInSession(seat, link), deadline).catch(() => refused(v7PassFault('V7 delivery pass failed')));

export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink) => runPollPass<D>(directory, link);

export const runV7ScheduledPass = async (argv: readonly string[]) => {
  const deadline = startV7PassDeadline();
  const input = await readV7ScheduledInput(argv);
  const result = input.ok ? await runPollPass(input.value.directory, input.value.link, deadline) : input;
  return result.ok ? 0 : reportV7ScheduledFailure(result.error);
};

type AgentDelivery = { record: V7MailRecord; delivery: string };
export const settleV7AgentDeliveryInSession = async (seat: V7SeatSession, delivery: AgentDelivery) => {
  const record = v7MailRecordSchema.safeParse(delivery.record);
  if (!record.success || record.data.kind !== 'receipt' || !v7MailAckSchema.safeParse({ format: 7, id: record.data.id, delivery: delivery.delivery }).success) {
    return v7ApprovalInvalid();
  }
  const { state, identity } = seat.current().record.body;
  if (state.phase !== 'agent' && state.phase !== 'agent-export') return v7Refused();
  const { roster, grant } = beforeOf(state);
  const settled = await receiveSeatReceipt(record.data, identity, state, v7ApprovalAuthority(roster, grant), seat);
  if (!settled.ok) return settled;
  const proof = await confirmV7AgentReceipt(seat, { record: record.data, delivery: delivery.delivery });
  return proof.ok ? { ok: true, value: { status: settled.value, proof: proof.value } } as const : proof;
};

export const runV7AgentReceiptPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, delivery: AgentDelivery) =>
  withV7PassSeat<string, D>(directory, async (seat) => {
    const settled = await settleV7AgentDeliveryInSession(seat, delivery);
    if (!settled.ok) return settled;
    const acknowledged = await acknowledgeV7AgentReceiptInSession(seat, link, delivery, settled.value.proof);
    if (!acknowledged.ok) return acknowledged;
    return acknowledged.value.ok ? passed(settled.value.status) : acknowledged.value;
  });
