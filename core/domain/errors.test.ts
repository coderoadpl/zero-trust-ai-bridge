import { describe, expect, it } from 'vitest';

import {
  appError,
  approvalInvalid,
  approvalRequired,
  conflict,
  constraintViolation,
  credentialExpired,
  ERROR_CODES,
  forbidden,
  internal,
  interrupted,
  notFound,
  notReversible,
  providerError,
  preflightFailed,
  egressRefused,
  rateLimited,
  queueFull,
  reauthRequired,
  scopeMissing,
  staleTarget,
  unauthorized,
  uncertainOutcome,
  undoFailed,
  validation,
} from './errors.js';

describe('error taxonomy', () => {
  it('omits details when none are given', () => {
    expect(appError('internal', 'nope')).toEqual({ code: 'internal', message: 'nope' });
  });

  it('carries details when given', () => {
    expect(appError('validation', 'bad', { field: 'x' })).toEqual({
      code: 'validation',
      message: 'bad',
      details: { field: 'x' },
    });
  });

  it('builds every taxonomy code from a helper', () => {
    const built = [
      validation('bad'),
      unauthorized(),
      forbidden(),
      notFound(),
      conflict(),
      internal(),
      constraintViolation(),
      approvalRequired(),
      approvalInvalid(),
      credentialExpired(),
      rateLimited(),
      queueFull(),
      providerError(),
      notReversible(),
      reauthRequired(),
      undoFailed(),
      staleTarget(),
      scopeMissing(),
      interrupted(),
      uncertainOutcome(),
      preflightFailed(),
      egressRefused(),
    ];
    expect(built.map((error) => error.code).sort()).toEqual([...ERROR_CODES].sort());
  });

  it('matches the bridge taxonomy exactly', () => {
    expect(ERROR_CODES).toEqual([
      'validation',
      'unauthorized',
      'forbidden',
      'not_found',
      'conflict',
      'internal',
      'constraint_violation',
      'approval_required',
      'approval_invalid',
      'credential_expired',
      'rate_limited',
      'queue_full',
      'provider_error',
      'not_reversible',
      'reauth_required',
      'undo_failed',
      'stale_target',
      'scope_missing',
      'interrupted',
      'uncertain_outcome',
      'preflight_failed',
      'egress_refused',
    ]);
  });
});
