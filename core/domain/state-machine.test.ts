import { describe, expect, it } from 'vitest';

import { operationStatusSchema, projectStatusSchema, type ProjectStatus } from './index.js';
import {
  applyTransition,
  deriveProjectStatus,
  TRANSITION_EVENTS,
  TRANSITION_GUARDS,
  type ProjectStatusOperation,
  type TransitionGuard,
  type TransitionGuardContext,
  type TransitionRule,
  transitionTable,
} from './state-machine.js';

type ProjectStatusCase = Readonly<{
  statuses: readonly ProjectStatusOperation['status'][];
  submitted: boolean;
  expected: ProjectStatus;
}>;

const allTrue = (guards: readonly TransitionGuard[]): TransitionGuardContext => {
  const guardCtx: Partial<Record<TransitionGuard, boolean>> = {};

  for (const guard of guards) {
    guardCtx[guard] = true;
  }

  return guardCtx;
};

const firstFalse = (guards: readonly TransitionGuard[]): TransitionGuardContext => {
  const guard = guards[0];
  if (guard === undefined) throw new Error('Expected a guarded transition');
  return { ...allTrue(guards), [guard]: false };
};

const operation = (status: ProjectStatusOperation['status'], kind: ProjectStatusOperation['kind'] = 'write') => ({
  kind,
  status,
});

const illegalTransition: TransitionRule = { to: null, guards: [] };

const illegalTransitions = {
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
} satisfies Readonly<Record<(typeof TRANSITION_EVENTS)[number], TransitionRule>>;

const expectedTransitionTable = {
  proposed: {
    ...illegalTransitions,
    autoAuthorized: { to: 'approved', guards: ['autoAuthorizationAllowed'] },
    ownerApproved: { to: 'approved', guards: ['approvalRecordValidAndBound'] },
    ownerInitiated: { to: 'approved', guards: ['ownerInitiatedUndo'] },
    ownerRejected: { to: 'rejected', guards: ['ownerRejectionRecorded'] },
    projectCancelled: { to: 'cancelled', guards: ['projectCancellationObserved'] },
    ttlElapsed: { to: 'expired', guards: ['ttlElapsed'] },
  },
  approved: {
    ...illegalTransitions,
    executionStarted: { to: 'executing', guards: ['executionStartAllowed'] },
    executionDenied: { to: 'failed', guards: ['executionDeniedRecorded'] },
    projectCancelled: { to: 'cancelled', guards: ['projectCancellationObserved'] },
    ttlElapsed: { to: 'expired', guards: ['ttlElapsed'] },
  },
  rejected: illegalTransitions,
  executing: {
    ...illegalTransitions,
    providerSucceeded: { to: 'executed', guards: ['providerResultPersisted'] },
    providerFailed: { to: 'failed', guards: ['providerErrorPersisted'] },
    interrupted: { to: 'failed', guards: ['executionInterruptedAtBoot'] },
  },
  executed: {
    ...illegalTransitions,
    undoStarted: { to: 'undoing', guards: ['undoStartAllowed'] },
  },
  failed: {
    ...illegalTransitions,
    retryRequested: { to: 'executing', guards: ['retryAllowed'] },
  },
  undoing: {
    ...illegalTransitions,
    interrupted: { to: 'undo_failed', guards: ['executionInterruptedAtBoot'] },
    undoSucceeded: { to: 'undone', guards: ['undoResultPersisted'] },
    undoFailed: { to: 'undo_failed', guards: ['undoErrorPersisted'] },
  },
  undone: illegalTransitions,
  undo_failed: {
    ...illegalTransitions,
    undoStarted: { to: 'undoing', guards: ['undoStartAllowed'] },
  },
  cancelled: illegalTransitions,
  expired: illegalTransitions,
} satisfies typeof transitionTable;

const projectStatusCases: readonly ProjectStatusCase[] = [
  { statuses: [], submitted: false, expected: 'draft' },
  { statuses: [], submitted: true, expected: 'submitted' },
  { statuses: ['undoing'], submitted: true, expected: 'executing' },
  { statuses: ['executing'], submitted: true, expected: 'executing' },
  { statuses: ['approved', 'executed'], submitted: true, expected: 'executing' },
  { statuses: ['approved', 'rejected', 'executed'], submitted: true, expected: 'executing' },
  { statuses: ['undone'], submitted: true, expected: 'undone' },
  { statuses: ['undone', 'executed'], submitted: true, expected: 'partially_undone' },
  { statuses: ['undo_failed', 'executed'], submitted: true, expected: 'partially_undone' },
  { statuses: ['failed'], submitted: true, expected: 'failed' },
  { statuses: ['failed', 'executed'], submitted: true, expected: 'partially_failed' },
  { statuses: ['executed'], submitted: true, expected: 'executed' },
  { statuses: ['executed', 'cancelled'], submitted: true, expected: 'cancelled' },
  { statuses: ['failed', 'cancelled'], submitted: true, expected: 'cancelled' },
  { statuses: ['executed', 'expired'], submitted: true, expected: 'cancelled' },
  { statuses: ['cancelled', 'expired'], submitted: true, expected: 'cancelled' },
  { statuses: ['cancelled'], submitted: true, expected: 'cancelled' },
  { statuses: ['expired'], submitted: true, expected: 'expired' },
  { statuses: ['rejected'], submitted: true, expected: 'rejected' },
  { statuses: ['approved', 'rejected'], submitted: true, expected: 'partially_approved' },
  { statuses: ['approved', 'cancelled'], submitted: true, expected: 'executing' },
  { statuses: ['approved'], submitted: true, expected: 'approved' },
  { statuses: ['proposed'], submitted: false, expected: 'draft' },
  { statuses: ['proposed'], submitted: true, expected: 'submitted' },
  { statuses: ['proposed', 'rejected'], submitted: true, expected: 'submitted' },
];

describe('operation transition table', () => {
  it('exposes the guard vocabulary used by the table', () => {
    expect(TRANSITION_GUARDS).toEqual([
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
    ]);
  });

  it('matches the PRD transition table exactly', () => {
    expect(transitionTable).toEqual(expectedTransitionTable);
  });

  it('transitions every legal pair and fails closed for denied or missing guard verdicts', () => {
    for (const status of operationStatusSchema.options) {
      for (const event of TRANSITION_EVENTS) {
        const rule = expectedTransitionTable[status][event];

        if (rule.to !== null) {
          expect(applyTransition(status, event, allTrue(rule.guards))).toEqual({ ok: true, value: rule.to });
          expect(applyTransition(status, event, firstFalse(rule.guards))).toMatchObject({
            ok: false,
            error: { code: 'conflict' },
          });
          expect(() => applyTransition(status, event, {})).toThrow('Missing guard verdict');
        }
      }
    }
  });

  it('returns conflict for every illegal pair', () => {
    for (const status of operationStatusSchema.options) {
      for (const event of TRANSITION_EVENTS) {
        const rule = expectedTransitionTable[status][event];

        if (rule.to === null) {
          expect(applyTransition(status, event, {})).toEqual({
            ok: false,
            error: { code: 'conflict', message: `Illegal transition from ${status} on ${event}` },
          });
        }
      }
    }
  });

  it('throws when a legal transition is missing a guard verdict', () => {
    expect(() =>
      applyTransition('proposed', 'autoAuthorized', {
        autoAuthorizationAllowed: true,
      }),
    ).not.toThrow();

    expect(() => applyTransition('proposed', 'ownerApproved', {})).toThrow(
      'Missing guard verdict for approvalRecordValidAndBound',
    );
  });

  it('returns conflict when a guard denies a legal transition', () => {
    expect(applyTransition('proposed', 'autoAuthorized', { autoAuthorizationAllowed: false })).toEqual({
      ok: false,
      error: {
        code: 'conflict',
        message: 'Guard autoAuthorizationAllowed denied transition from proposed on autoAuthorized',
      },
    });
  });

  it('guards owner initiated undo approval', () => {
    expect(applyTransition('proposed', 'ownerInitiated', { ownerInitiatedUndo: true })).toEqual({
      ok: true,
      value: 'approved',
    });
    expect(applyTransition('proposed', 'ownerInitiated', { ownerInitiatedUndo: false })).toEqual({
      ok: false,
      error: {
        code: 'conflict',
        message: 'Guard ownerInitiatedUndo denied transition from proposed on ownerInitiated',
      },
    });
  });

  it('guards boot-time interruption handling', () => {
    expect(applyTransition('executing', 'interrupted', { executionInterruptedAtBoot: true })).toEqual({
      ok: true,
      value: 'failed',
    });
  });

  it('guards cancellation from approved', () => {
    expect(applyTransition('approved', 'projectCancelled', { projectCancellationObserved: true })).toEqual({
      ok: true,
      value: 'cancelled',
    });
  });

  it('guards undo retry from undo failed', () => {
    expect(applyTransition('undo_failed', 'undoStarted', { undoStartAllowed: true })).toEqual({
      ok: true,
      value: 'undoing',
    });
  });
});

describe('project status derivation', () => {
  it('exposes the thirteen project statuses from the PRD', () => {
    expect(projectStatusSchema.options).toEqual([
      'draft',
      'submitted',
      'approved',
      'partially_approved',
      'rejected',
      'executing',
      'executed',
      'partially_failed',
      'failed',
      'undone',
      'partially_undone',
      'cancelled',
      'expired',
    ]);
  });

  it.each(projectStatusCases)('derives $expected from $statuses', ({ statuses, submitted, expected }) => {
    const operations = statuses.map((status) => operation(status));

    expect(deriveProjectStatus(operations, { submitted })).toBe(expected);
  });

  it('ignores read records', () => {
    expect(deriveProjectStatus([operation('executing', 'read')], { submitted: false })).toBe('draft');
    expect(deriveProjectStatus([operation('executing', 'read'), operation('executed')], { submitted: true })).toBe(
      'executed',
    );
    expect(deriveProjectStatus([operation('executed', 'read')], { submitted: true })).toBe('submitted');
    expect(deriveProjectStatus([operation('executed', 'undo')], { submitted: true })).toBe('executed');
  });

  it.each([
    { started: 'executed', expected: 'executed' },
    { started: 'failed', expected: 'failed' },
    { started: 'cancelled', expected: 'cancelled' },
    { started: 'expired', expected: 'expired' },
    { started: 'undone', expected: 'undone' },
    { started: 'undo_failed', expected: 'partially_undone' },
  ] as const)('drops rejected items once one reached $started', ({ started, expected }) => {
    expect(deriveProjectStatus([operation(started), operation('rejected')], { submitted: true })).toBe(expected);
  });

  it('derives partially_failed from a rejected, an executed and a failed item', () => {
    expect(
      deriveProjectStatus([operation('executed'), operation('failed'), operation('rejected')], { submitted: true }),
    ).toBe('partially_failed');
  });

  it('reaches undone and partially_undone with compensation records present', () => {
    expect(
      deriveProjectStatus(
        [operation('undone'), operation('undone'), operation('executed', 'undo'), operation('executed', 'undo')],
        { submitted: true },
      ),
    ).toBe('undone');
    expect(
      deriveProjectStatus([operation('undone'), operation('executed'), operation('executed', 'undo')], {
        submitted: true,
      }),
    ).toBe('partially_undone');
    expect(
      deriveProjectStatus([operation('undo_failed'), operation('executed'), operation('failed', 'undo')], {
        submitted: true,
      }),
    ).toBe('partially_undone');
  });
});
