import { z } from 'zod';

type JsonScalar = string | number | boolean | null;

export type JsonValue = JsonScalar | readonly JsonValue[] | { readonly [key: string]: JsonValue };

const jsonScalarSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);

export const jsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([jsonScalarSchema, z.array(jsonValueSchema), z.record(z.string(), jsonValueSchema)]),
);

export const jsonObjectSchema: z.ZodType<{ readonly [key: string]: JsonValue }> = z.record(
  z.string(),
  jsonValueSchema,
);

const stringifyScalar = (value: JsonScalar): string => {
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new TypeError('Canonical JSON cannot encode non-finite numbers');
  }
  return JSON.stringify(value);
};

const isJsonObject = (value: unknown): value is Record<string, unknown> => {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  return Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null;
};

const serialize = (value: unknown): string => {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number') {
    return stringifyScalar(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(serialize).join(',')}]`;
  }
  if (isJsonObject(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${stringifyScalar(key)}:${serialize(value[key])}`)
      .join(',')}}`;
  }
  throw new TypeError('Canonical JSON cannot encode this value');
};

export const canonicalize = (value: JsonValue): string => serialize(value);
