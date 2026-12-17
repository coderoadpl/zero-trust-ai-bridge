import { z } from 'zod';

export const publicBasePathSchema = z
  .string()
  .regex(/^(?:\/[a-z0-9-]+)*$/u, 'expected empty or /segment[/segment…] of lower-case letters, digits and dashes, no trailing slash');

export type PublicBasePath = z.output<typeof publicBasePathSchema>;

export const basePathFromMountPrefix = (prefix: string): PublicBasePath =>
  publicBasePathSchema.parse(prefix.endsWith('/') ? prefix.slice(0, -1) : prefix);

export const mountPrefixFromBasePath = (basePath: PublicBasePath): string => `${basePath}/`;
