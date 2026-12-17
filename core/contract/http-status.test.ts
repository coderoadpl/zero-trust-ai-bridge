import { describe, expect, it } from 'vitest';

import { ERROR_CODES } from '#core/domain/index.js';

import { EXIT_CODE_BY_ERROR_CODE, HTTP_STATUS_BY_ERROR_CODE } from './http-status.js';

describe('taxonomy mappings', () => {
  it('matches the PRD HTTP status table', () => {
    expect(HTTP_STATUS_BY_ERROR_CODE).toEqual({
      validation: 400,
      unauthorized: 401,
      forbidden: 403,
      not_found: 404,
      conflict: 409,
      internal: 500,
      constraint_violation: 403,
      approval_required: 409,
      approval_invalid: 409,
      credential_expired: 401,
      rate_limited: 429,
      queue_full: 429,
      provider_error: 502,
      not_reversible: 409,
      reauth_required: 409,
      undo_failed: 500,
      stale_target: 409,
      scope_missing: 403,
      interrupted: 500,
      uncertain_outcome: 500,
      preflight_failed: 503,
      egress_refused: 403,
    });
  });

  it('matches the PRD exit code table', () => {
    expect(EXIT_CODE_BY_ERROR_CODE).toEqual({
      validation: 2,
      unauthorized: 3,
      forbidden: 4,
      not_found: 5,
      conflict: 6,
      internal: 10,
      constraint_violation: 20,
      approval_required: 21,
      approval_invalid: 22,
      credential_expired: 23,
      rate_limited: 24,
      queue_full: 35,
      provider_error: 25,
      not_reversible: 26,
      reauth_required: 27,
      undo_failed: 28,
      stale_target: 29,
      scope_missing: 30,
      interrupted: 31,
      uncertain_outcome: 32,
      preflight_failed: 33,
      egress_refused: 34,
    });
  });

  it('maps every error code to an HTTP status and an exit code', () => {
    for (const code of ERROR_CODES) {
      expect(HTTP_STATUS_BY_ERROR_CODE[code]).toBeGreaterThanOrEqual(400);
      expect(EXIT_CODE_BY_ERROR_CODE[code]).toBeGreaterThan(0);
    }
  });

  it('keeps exit codes unique per error code', () => {
    const exitCodes = Object.values(EXIT_CODE_BY_ERROR_CODE);
    expect(new Set(exitCodes).size).toBe(exitCodes.length);
  });
});
