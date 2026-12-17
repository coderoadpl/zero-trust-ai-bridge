import { appError, type AppError } from '#core/domain/index.js';

const BRIDGE_UNREACHABLE_REASON = 'bridge_unreachable';

const GATEWAY_STATUSES: ReadonlySet<number> = new Set([502, 503, 504]);

const remedyFor = (baseUrl: string): string => `check that the bridge is running at ${baseUrl.length === 0 ? 'this origin' : baseUrl}`;

export const networkError = (path: string, baseUrl: string): AppError =>
  appError('internal', `Network error calling ${path}`, { reason: BRIDGE_UNREACHABLE_REASON, remedy: remedyFor(baseUrl) });

export const isGatewayStatus = (status: number): boolean => GATEWAY_STATUSES.has(status);

export const gatewayError = (path: string, status: number, baseUrl: string): AppError =>
  appError('internal', `No bridge answer from ${path} (HTTP ${String(status)})`, { reason: BRIDGE_UNREACHABLE_REASON, remedy: remedyFor(baseUrl) });

export const isTransientReadError = (error: AppError): boolean =>
  error.code === 'rate_limited' ||
  (error.code === 'internal' &&
    typeof error.details === 'object' &&
    error.details !== null &&
    'reason' in error.details &&
    error.details.reason === BRIDGE_UNREACHABLE_REASON);
