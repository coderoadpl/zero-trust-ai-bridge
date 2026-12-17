import { conflict, type AppError } from './errors.js';
import type { OperationKind, OperationStatus } from './operation.js';
import type { ProjectStatus } from './project.js';
import { err, ok, type Result } from './result.js';

export const TRANSITION_EVENTS = [
  'autoAuthorized',
  'ownerApproved',
  'ownerInitiated',
  'ownerRejected',
  'projectCancelled',
  'ttlElapsed',
  'executionStarted',
  'executionDenied',
  'providerSucceeded',
  'providerFailed',
  'interrupted',
  'undoStarted',
  'undoSucceeded',
  'undoFailed',
  'retryRequested',
] as const;

export type TransitionEvent = (typeof TRANSITION_EVENTS)[number];

export const TRANSITION_GUARDS = [
  'autoAuthorizationAllowed',
  'approvalRecordValidAndBound',
  'ownerInitiatedUndo',
  'ownerRejectionRecorded',
  'projectCancellationObserved',
  'ttlElapsed',
  'executionStartAllowed',
  'executionDeniedRecorded',
  'providerResultPersisted',
  'providerErrorPersisted',
  'executionInterruptedAtBoot',
  'undoStartAllowed',
  'undoResultPersisted',
  'undoErrorPersisted',
  'retryAllowed',
] as const;

export type TransitionGuard = (typeof TRANSITION_GUARDS)[number];

export type TransitionGuardContext = Readonly<Partial<Record<TransitionGuard, boolean>>>;

export type TransitionRule =
  | {
      to: OperationStatus;
      guards: readonly TransitionGuard[];
    }
  | {
      to: null;
      guards: readonly [];
    };

const illegalTransition: TransitionRule = { to: null, guards: [] };

const illegalTransitions: Readonly<Record<TransitionEvent, TransitionRule>> = {
  autoAuthorized: illegalTransition,
  ownerApproved: illegalTransition,
  ownerInitiated: illegalTransition,
  ownerRejected: illegalTransition,
  projectCancelled: illegalTransition,
  ttlElapsed: illegalTransition,
  executionStarted: illegalTransition,
  executionDenied: illegalTransition,
  providerSucceeded: illegalTransition,
  providerFailed: illegalTransition,
  interrupted: illegalTransition,
  undoStarted: illegalTransition,
  undoSucceeded: illegalTransition,
  undoFailed: illegalTransition,
  retryRequested: illegalTransition,
};

const transition = (to: OperationStatus, guards: readonly TransitionGuard[]): TransitionRule => ({ to, guards });

export const transitionTable: Readonly<Record<OperationStatus, Readonly<Record<TransitionEvent, TransitionRule>>>> = {
  proposed: {
    ...illegalTransitions,
    autoAuthorized: transition('approved', ['autoAuthorizationAllowed']),
    ownerApproved: transition('approved', ['approvalRecordValidAndBound']),
    ownerInitiated: transition('approved', ['ownerInitiatedUndo']),
    ownerRejected: transition('rejected', ['ownerRejectionRecorded']),
    projectCancelled: transition('cancelled', ['projectCancellationObserved']),
    ttlElapsed: transition('expired', ['ttlElapsed']),
  },
  approved: {
    ...illegalTransitions,
    executionStarted: transition('executing', ['executionStartAllowed']),
    executionDenied: transition('failed', ['executionDeniedRecorded']),
    projectCancelled: transition('cancelled', ['projectCancellationObserved']),
    ttlElapsed: transition('expired', ['ttlElapsed']),
  },
  rejected: illegalTransitions,
  executing: {
    ...illegalTransitions,
    providerSucceeded: transition('executed', ['providerResultPersisted']),
    providerFailed: transition('failed', ['providerErrorPersisted']),
    interrupted: transition('failed', ['executionInterruptedAtBoot']),
  },
  executed: {
    ...illegalTransitions,
    undoStarted: transition('undoing', ['undoStartAllowed']),
  },
  failed: {
    ...illegalTransitions,
    retryRequested: transition('executing', ['retryAllowed']),
  },
  undoing: {
    ...illegalTransitions,
    interrupted: transition('undo_failed', ['executionInterruptedAtBoot']),
    undoSucceeded: transition('undone', ['undoResultPersisted']),
    undoFailed: transition('undo_failed', ['undoErrorPersisted']),
  },
  undone: illegalTransitions,
  undo_failed: {
    ...illegalTransitions,
    undoStarted: transition('undoing', ['undoStartAllowed']),
  },
  cancelled: illegalTransitions,
  expired: illegalTransitions,
};

export const applyTransition = (
  status: OperationStatus,
  event: TransitionEvent,
  guardCtx: TransitionGuardContext,
): Result<OperationStatus, AppError> => {
  const rule = transitionTable[status][event];

  if (rule.to === null) {
    return err(conflict(`Illegal transition from ${status} on ${event}`));
  }

  for (const guard of rule.guards) {
    const verdict = guardCtx[guard];

    if (verdict === undefined) {
      throw new Error(`Missing guard verdict for ${guard}`);
    }

    if (!verdict) {
      return err(conflict(`Guard ${guard} denied transition from ${status} on ${event}`));
    }
  }

  return ok(rule.to);
};

export type ProjectStatusOperation = Readonly<{
  kind: OperationKind;
  status: OperationStatus;
}>;

const startedTerminalStatuses: ReadonlySet<OperationStatus> = new Set([
  'executed',
  'failed',
  'undone',
  'undo_failed',
  'cancelled',
  'expired',
]);

const postApprovalStatuses: ReadonlySet<OperationStatus> = new Set([
  'executed',
  'failed',
  'cancelled',
  'expired',
]);

export interface ProjectStatusContext {
  submitted: boolean;
}

export const deriveProjectStatus = (
  operations: readonly ProjectStatusOperation[],
  context: ProjectStatusContext,
): ProjectStatus => {
  const settled = operations.filter((operation) => operation.kind !== 'read');
  const statuses = settled.map((operation) => operation.status);

  if (statuses.length === 0) {
    return context.submitted ? 'submitted' : 'draft';
  }

  if (statuses.some((status) => status === 'undoing' || status === 'executing')) {
    return 'executing';
  }

  const started = statuses.some((status) => startedTerminalStatuses.has(status));

  if (
    statuses.includes('approved') &&
    started &&
    statuses.every(
      (status) => status === 'approved' || status === 'rejected' || startedTerminalStatuses.has(status),
    )
  ) {
    return 'executing';
  }

  const writeStatuses = settled
    .filter((operation) => operation.kind === 'write')
    .map((operation) => operation.status);
  const candidates = writeStatuses.length === 0 ? statuses : writeStatuses;
  const evaluated = started ? candidates.filter((status) => status !== 'rejected') : candidates;
  const has = (status: OperationStatus): boolean => evaluated.includes(status);
  const all = (status: OperationStatus): boolean =>
    evaluated.length > 0 && evaluated.every((operationStatus) => operationStatus === status);

  if (all('undone')) {
    return 'undone';
  }

  if (has('undone') || has('undo_failed')) {
    return 'partially_undone';
  }

  if (all('failed')) {
    return 'failed';
  }

  if (has('failed') && has('executed')) {
    return 'partially_failed';
  }

  if (all('executed')) {
    return 'executed';
  }

  if (all('expired')) {
    return 'expired';
  }

  if (evaluated.length > 0 && evaluated.every((status) => postApprovalStatuses.has(status))) {
    return 'cancelled';
  }

  if (statuses.every((status) => status === 'rejected')) {
    return 'rejected';
  }

  if (statuses.includes('approved') && statuses.includes('rejected')) {
    return 'partially_approved';
  }

  if (statuses.every((status) => status === 'approved')) {
    return 'approved';
  }

  return context.submitted ? 'submitted' : 'draft';
};
