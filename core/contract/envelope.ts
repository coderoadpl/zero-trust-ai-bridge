import { z } from 'zod';

import { ERROR_CODES, type AppError, type Result } from '#core/domain/index.js';

const apiErrorSchema = z.object({
  code: z.enum(ERROR_CODES),
  message: z.string(),
  details: z.unknown().optional(),
});

export const looseEnvelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: apiErrorSchema }),
]);

export type Envelope<T> = { ok: true; data: T } | { ok: false; error: AppError };

export const ownerPeerDeniedDetailsSchema = z.object({
  reason: z.literal('owner_peer_denied'),
});

export const toEnvelope = <T>(result: Result<T, AppError>): Envelope<T> =>
  result.ok ? { ok: true, data: result.value } : { ok: false, error: result.error };
