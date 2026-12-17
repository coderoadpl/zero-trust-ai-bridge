export const ERROR_CODES = [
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
  'egress_refused'
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

export interface AppError {
  code: ErrorCode;
  message: string;
  details?: unknown;
}

export const appError = (code: ErrorCode, message: string, details?: unknown): AppError =>
  details === undefined ? { code, message } : { code, message, details };

export const unauthorized = (message = 'Authentication required', details?: unknown): AppError =>
  appError('unauthorized', message, details);

export const forbidden = (message = 'Not allowed', details?: unknown): AppError => appError('forbidden', message, details);

export const notFound = (message = 'Not found'): AppError => appError('not_found', message);

export const validation = (message: string, details?: unknown): AppError => appError('validation', message, details);

export const conflict = (message = 'Conflict', details?: unknown): AppError => appError('conflict', message, details);

export const internal = (message = 'Internal error'): AppError => appError('internal', message);

export const constraintViolation = (message = 'Constraint violation', details?: unknown): AppError =>
  appError('constraint_violation', message, details);

export const approvalRequired = (message = 'Approval required', details?: unknown): AppError =>
  appError('approval_required', message, details);

export const approvalInvalid = (message = 'Approval invalid', details?: unknown): AppError =>
  appError('approval_invalid', message, details);

export const credentialExpired = (message = 'Credential expired', details?: unknown): AppError =>
  appError('credential_expired', message, details);

export const queueFull = (message = 'Mailbox is full'): AppError => appError('queue_full', message);

export const rateLimited = (message = 'Rate limit exceeded', details?: unknown): AppError =>
  appError('rate_limited', message, details);

export const providerError = (message = 'Provider error', details?: unknown): AppError =>
  appError('provider_error', message, details);

export const notReversible = (message = 'Operation is not reversible', details?: unknown): AppError =>
  appError('not_reversible', message, details);

export const reauthRequired = (message = 'Reauthentication required', details?: unknown): AppError =>
  appError('reauth_required', message, details);

export const undoFailed = (message = 'Undo failed', details?: unknown): AppError =>
  appError('undo_failed', message, details);

export const staleTarget = (message = 'Target is stale', details?: unknown): AppError =>
  appError('stale_target', message, details);

export const scopeMissing = (message = 'Required scope is missing', details?: unknown): AppError =>
  appError('scope_missing', message, details);

export const interrupted = (message = 'Execution was interrupted', details?: unknown): AppError =>
  appError('interrupted', message, details);

export const uncertainOutcome = (message = 'Outcome is uncertain', details?: unknown): AppError =>
  appError('uncertain_outcome', message, details);

export const preflightFailed = (message = 'Preflight checks failed', details?: unknown): AppError =>
  appError('preflight_failed', message, details);

export const egressRefused = (message = 'Egress policy refused the outbound call', details?: unknown): AppError =>
  appError('egress_refused', message, details);
