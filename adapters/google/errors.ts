import { z } from 'zod';

import {
  appError,
  providerError,
  rateLimited,
  reauthRequired,
  scopeMissing,
  uncertainOutcome,
  type AppError,
} from '#core/domain/index.js';

const optionalNumber = z.number().int().optional().catch(undefined);
const optionalString = z.string().optional().catch(undefined);

const failureSchema = z.object({
  status: optionalNumber,
  response: z
    .object({
      status: optionalNumber,
      data: z
        .object({
          error: z
            .object({
              code: optionalNumber,
              status: optionalString,
              errors: z.object({ reason: optionalString }).array().optional().catch(undefined),
            })
            .optional()
            .catch(undefined),
        })
        .optional()
        .catch(undefined),
    })
    .optional()
    .catch(undefined),
});

const detailsSchema = z.object({ status: z.number().int().nullable() });

const RATE_REASONS: ReadonlySet<string> = new Set([
  'rateLimitExceeded',
  'userRateLimitExceeded',
  'quotaExceeded',
  'dailyLimitExceeded',
  'RESOURCE_EXHAUSTED',
]);

const SCOPE_REASONS: ReadonlySet<string> = new Set([
  'insufficientPermissions',
  'insufficientScope',
  'ACCESS_TOKEN_SCOPE_INSUFFICIENT',
  'PERMISSION_DENIED',
]);

interface GoogleFailure {
  status: number | null;
  reasons: readonly string[];
}

const readFailure = (cause: unknown): GoogleFailure => {
  const parsed = failureSchema.safeParse(cause);
  if (!parsed.success) return { status: null, reasons: [] };
  const body = parsed.data.response?.data?.error;
  const status = parsed.data.status ?? parsed.data.response?.status ?? body?.code ?? null;
  const reasons = [
    ...(body?.status === undefined ? [] : [body.status]),
    ...(body?.errors ?? []).flatMap((entry) => (entry.reason === undefined ? [] : [entry.reason])),
  ];
  return { status, reasons };
};

const mentions = (reasons: readonly string[], known: ReadonlySet<string>): boolean =>
  reasons.some((reason) => known.has(reason));

export const providerCallStatus = (error: AppError): number | null | undefined => {
  const parsed = detailsSchema.safeParse(error.details);
  return parsed.success ? parsed.data.status : undefined;
};

export const isRetryableFailure = (error: AppError): boolean => {
  const status = providerCallStatus(error);
  return status === 429 || status === 503;
};

export const isUncertainFailure = (error: AppError): boolean => {
  const status = providerCallStatus(error);
  return status === null || (status !== undefined && status >= 500);
};

export const asUncertainOutcome = (error: AppError, method: string): AppError =>
  uncertainOutcome(`${method} may already have taken effect; inspect the account before retrying`, {
    status: providerCallStatus(error) ?? null,
  });

export const mapGoogleFailure = (cause: unknown): AppError => {
  const { status, reasons } = readFailure(cause);
  const details = { status };
  if (status === null) return providerError('Google call failed before a response arrived', details);
  if (status === 429) return rateLimited('Google rate limit exceeded', details);
  if (status === 403) {
    return mentions(reasons, RATE_REASONS)
      ? rateLimited('Google rate limit exceeded', details)
      : scopeMissing('Google refused the call for lack of scope', details);
  }
  if (status === 401) {
    return mentions(reasons, SCOPE_REASONS)
      ? scopeMissing('Google refused the call for lack of scope', details)
      : reauthRequired('Google rejected the access token; reconnect the account', details);
  }
  if (status === 404) return appError('not_found', 'Google resource not found', details);
  return providerError('Google returned an error', details);
};
