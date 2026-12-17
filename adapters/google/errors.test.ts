import { describe, expect, it } from 'vitest';

import { providerError, rateLimited } from '#core/domain/index.js';

import {
  asUncertainOutcome,
  isRetryableFailure,
  isUncertainFailure,
  mapGoogleFailure,
  providerCallStatus,
} from './errors.js';

const gaxiosFailure = (status: number, reason: string, apiStatus = 'PERMISSION_DENIED'): unknown => ({
  status,
  message: 'Google said no',
  response: {
    status,
    data: { error: { code: status, message: 'Google said no', status: apiStatus, errors: [{ reason }] } },
  },
});

describe('mapGoogleFailure', () => {
  it('maps an insufficient-scope 403 to scope_missing', () => {
    expect(mapGoogleFailure(gaxiosFailure(403, 'insufficientPermissions'))).toEqual({
      code: 'scope_missing',
      message: 'Google refused the call for lack of scope',
      details: { status: 403 },
    });
  });

  it('maps a quota 403 to rate_limited', () => {
    expect(mapGoogleFailure(gaxiosFailure(403, 'quotaExceeded', 'RESOURCE_EXHAUSTED')).code).toBe('rate_limited');
    expect(mapGoogleFailure(gaxiosFailure(403, 'dailyLimitExceeded', 'RESOURCE_EXHAUSTED')).code).toBe('rate_limited');
  });

  it('maps 429 to rate_limited', () => {
    expect(mapGoogleFailure(gaxiosFailure(429, 'rateLimitExceeded', 'RESOURCE_EXHAUSTED')).code).toBe('rate_limited');
  });

  it('maps an insufficient-scope 401 to scope_missing and any other 401 to reauth_required', () => {
    expect(mapGoogleFailure(gaxiosFailure(401, 'ACCESS_TOKEN_SCOPE_INSUFFICIENT', 'UNAUTHENTICATED')).code).toBe(
      'scope_missing',
    );
    expect(mapGoogleFailure(gaxiosFailure(401, 'authError', 'UNAUTHENTICATED')).code).toBe('reauth_required');
  });

  it('maps 404 to not_found', () => {
    expect(mapGoogleFailure(gaxiosFailure(404, 'notFound', 'NOT_FOUND')).code).toBe('not_found');
  });

  it('maps 5xx to provider_error with the status in details', () => {
    expect(mapGoogleFailure(gaxiosFailure(503, 'backendError', 'UNAVAILABLE'))).toEqual({
      code: 'provider_error',
      message: 'Google returned an error',
      details: { status: 503 },
    });
  });

  it('maps a response-less failure to provider_error with a null status', () => {
    expect(mapGoogleFailure(new Error('socket hang up'))).toEqual({
      code: 'provider_error',
      message: 'Google call failed before a response arrived',
      details: { status: null },
    });
    expect(mapGoogleFailure('ETIMEDOUT').details).toEqual({ status: null });
  });

  it('reads the status from the response body when the error carries no status', () => {
    expect(providerCallStatus(mapGoogleFailure({ response: { data: { error: { code: 404 } } } }))).toBe(404);
  });

  it('ignores an unparseable error body', () => {
    expect(mapGoogleFailure({ status: 400, response: { status: 400, data: 'not json' } })).toEqual({
      code: 'provider_error',
      message: 'Google returned an error',
      details: { status: 400 },
    });
  });
});

describe('failure classification', () => {
  it('retries only 429 and 503', () => {
    expect(isRetryableFailure(rateLimited('too fast', { status: 429 }))).toBe(true);
    expect(isRetryableFailure(providerError('unavailable', { status: 503 }))).toBe(true);
    expect(isRetryableFailure(providerError('boom', { status: 500 }))).toBe(false);
    expect(isRetryableFailure(providerError('gone', { status: null }))).toBe(false);
    expect(isRetryableFailure(providerError('no details'))).toBe(false);
  });

  it('treats a missing response and any 5xx as an uncertain outcome', () => {
    expect(isUncertainFailure(providerError('timeout', { status: null }))).toBe(true);
    expect(isUncertainFailure(providerError('boom', { status: 500 }))).toBe(true);
    expect(isUncertainFailure(providerError('unavailable', { status: 503 }))).toBe(true);
    expect(isUncertainFailure(rateLimited('too fast', { status: 429 }))).toBe(false);
    expect(isUncertainFailure(providerError('no details'))).toBe(false);
  });

  it('rewrites an uncertain failure into uncertain_outcome naming the call', () => {
    expect(asUncertainOutcome(providerError('timeout', { status: null }), 'messages.send')).toEqual({
      code: 'uncertain_outcome',
      message: 'messages.send may already have taken effect; inspect the account before retrying',
      details: { status: null },
    });
    expect(asUncertainOutcome(providerError('boom'), 'labels.create').details).toEqual({ status: null });
  });
});
