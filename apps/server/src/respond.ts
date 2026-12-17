import type { z } from 'zod';

import { HTTP_STATUS_BY_ERROR_CODE, toEnvelope } from '#core/contract/index.js';
import { err, internal, ok, type AppError, type Result } from '#core/domain/index.js';

export const respond = <T>(result: Result<T, AppError>): Response =>
  Response.json(toEnvelope(result), {
    status: result.ok ? 200 : HTTP_STATUS_BY_ERROR_CODE[result.error.code],
    headers: { 'cache-control': 'no-store' }
  });

export const respondWith = <Schema extends z.ZodType>(
  schema: Schema,
  result: Result<z.output<Schema>, AppError>,
): Response => {
  if (!result.ok) return respond(result);
  const parsed = schema.safeParse(result.value);
  return respond(parsed.success ? ok(parsed.data) : err(internal('Response data does not match the contract')));
};
