import { z } from 'zod';

import { canonicalize, jsonValueSchema } from '../domain/canonical-json.ts';
import { validation, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
export const v7Protocol = 'ztab/v7';
export const v7MaxWireBytes = 64 * 1024;
export const v7Base64url = (minBytes: number, maxBytes = minBytes) => z.string()
  .min(Math.ceil(minBytes * 4 / 3))
  .max(Math.ceil(maxBytes * 4 / 3))
  .refine((value) => {
    if (/[^A-Za-z0-9_-]/u.test(value)) return false;
    const remainder = value.length % 4;
    if (remainder === 1) return false;
    if (remainder === 0) return true;
    const trailingBits = remainder === 2 ? 4 : 2;
    return alphabet.indexOf(value.slice(-1)) % (2 ** trailingBits) === 0;
  });

export const v7DigestSchema = v7Base64url(32);
export const v7CanonicalBytes = (input: unknown) => new TextEncoder().encode(canonicalize(jsonValueSchema.parse(input)));
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const parseV7Canonical = <T>(schema: z.ZodType<T>, wire: Uint8Array, maximum: number): Result<T, AppError> => {
  const invalid = () => err(validation('Invalid canonical v7 record'));
  if (wire.byteLength > maximum) return invalid();
  try {
    const text = decoder.decode(wire);
    const value: unknown = JSON.parse(text);
    const parsed = schema.safeParse(value);
    return parsed.success && text === decoder.decode(v7CanonicalBytes(parsed.data)) ? ok(parsed.data) : invalid();
  } catch {
    return invalid();
  }
};

export const parseV7Wire = <T>(schema: z.ZodType<T>, wire: Uint8Array) => parseV7Canonical(schema, wire, v7MaxWireBytes);

export const v7ConsoleStatus = (status: string) => ok(status);
