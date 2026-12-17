import { v7ReceiptOutboxSchema, v7ReceiptRecoveryDeadline, type V7ApprovalJournal, type V7ReceiptOutbox } from '#core/contract/v7-approval.ts';
import type { V7MailRecord } from '#core/contract/v7-mailbox.ts';
import type { V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';
import { approvalInvalid, conflict, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

export const admitV7Intent = (journal: V7ApprovalJournal | undefined, intent: V7MailRecord, job: string, expiresAt: number, now: number): Result<V7ApprovalJournal, AppError> => {
  if (journal?.intent.id === intent.id) return ok(journal);
  if (journal && (journal.expiresAt > now || journal.decision?.phase === 'reserved')) return err(conflict('Local approval lane occupied'));
  if (journal?.decision?.phase === 'finished') {
    return err(conflict('Local approval lane finalized for this grant'));
  }
  return ok({ format: 8, intent, job, expiresAt, challenge: null, decision: null });
};

const journalOccupied = Symbol('v7 confirmed approval lane occupancy');
export const isV7JournalOccupied = (failure: AppError) => journalOccupied in failure;
export const confirmV7JournalOccupied = (_permit: V7EffectPermit, failure: AppError) =>
  err({ ...failure, [journalOccupied]: true });

export const reserveV7Decision = (journal: V7ApprovalJournal, decision: NonNullable<V7ApprovalJournal['decision']>): Result<V7ApprovalJournal, AppError> => {
  if (!journal.challenge || journal.decision !== null) return err(approvalInvalid());
  return ok({ ...journal, decision });
};

export const finishV7Decision = (journal: V7ApprovalJournal, id: string, receipt: V7MailRecord): Result<V7ApprovalJournal, AppError> => {
  if (journal.decision?.id !== id || journal.decision.phase !== 'reserved') return err(approvalInvalid());
  return ok({ ...journal, decision: { ...journal.decision, phase: 'finished', receipt } });
};

const receiptEntry = (journal: V7ApprovalJournal | undefined) => {
  if (!journal) return undefined;
  const { challenge, decision } = journal;
  if (!challenge || !decision) return undefined;
  return { decisionId: decision.id, decisionDigest: decision.recordDigest, binding: challenge.binding,
    deadline: v7ReceiptRecoveryDeadline(journal.expiresAt), receipt: decision.receipt };
};

const outboxCapacity = Symbol('v7 receipt outbox capacity');
export const isV7OutboxCapacity = (failure: AppError) => outboxCapacity in failure;

export const retainV7Receipts = (outbox: V7ReceiptOutbox | undefined, journal: V7ApprovalJournal | undefined, now: number) => {
  const entry = receiptEntry(journal);
  const retained = (outbox ?? []).filter(({ decisionId, deadline }) => deadline > now && decisionId !== entry?.decisionId);
  const checked = v7ReceiptOutboxSchema.safeParse(entry && now < entry.deadline ? [...retained, entry] : retained);
  if (checked.success) return ok(checked.data);
  const [issue] = checked.error.issues;
  return checked.error.issues.length === 1 && issue?.code === 'too_big' && issue.origin === 'array' && issue.path.length === 0
    ? err({ ...conflict('Local v7 receipt outbox is full'), [outboxCapacity]: true })
    : err(conflict('Invalid local v7 receipt outbox'));
};
