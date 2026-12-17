import { z } from 'zod';

export const uuidSchema = z.uuidv4();

export const isoDateTimeSchema = z.iso.datetime();

export const nullableIsoDateTimeSchema = isoDateTimeSchema.nullable();

export const nonEmptyStringSchema = z.string().min(1);

export const hashSchema = z.string().min(1);

const UUID_LENGTH = 36;

export const splitPrefixedToken = (token: string, prefix: string): { id: string; secret: string } => ({
  id: token.slice(prefix.length, prefix.length + UUID_LENGTH),
  secret: token.slice(prefix.length + UUID_LENGTH + 1),
});
