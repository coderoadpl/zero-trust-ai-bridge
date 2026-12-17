import { isAbsolute, resolve } from 'node:path';

import { z } from 'zod';

import { v7HttpsOriginSchema } from '#core/contract/v7-relay.ts';
import { v7Base64url, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

const envSchema = z.strictObject({
  ZTAB_V7_ORIGIN: v7HttpsOriginSchema,
  ZTAB_V7_DATA: z.string().refine((value) => isAbsolute(value) && resolve(value) === value && value !== '/'),
  ZTAB_V7_LISTEN_HOST: z.enum(['127.0.0.1', '0.0.0.0']).default('127.0.0.1'),
  ZTAB_V7_LISTEN_PORT: z.string().regex(/^(0|[1-9][0-9]{0,4})$/u).transform(Number).pipe(z.int().min(0).max(65535)).default(47317),
  ZTAB_V7_TENANT: uuidSchema,
  ZTAB_V7_SIGNER_SPKI: v7Base64url(91),
  ZTAB_V7_READER_SHA256: v7DigestSchema,
  ZTAB_V7_WRITER_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_AGENT_SHA256: v7DigestSchema.optional(),
  ZTAB_V7_MAIL_OWNER_SHA256: v7DigestSchema.optional(),
  ZTAB_V7_MAIL_EXECUTOR_SHA256: v7DigestSchema.optional(),
}).refine((env) => {
  const roles = [env.ZTAB_V7_MAIL_AGENT_SHA256, env.ZTAB_V7_MAIL_OWNER_SHA256, env.ZTAB_V7_MAIL_EXECUTOR_SHA256];
  const hashes = [env.ZTAB_V7_READER_SHA256, env.ZTAB_V7_WRITER_SHA256, ...roles].filter((hash) => hash !== undefined);
  return (roles.every((hash) => hash === undefined) || roles.every((hash) => hash !== undefined)) &&
    new Set(hashes).size === hashes.length;
});

const legacyNames = new Set(['APP_COMMIT_SHA', 'DATABASE_URL', 'WEB_DIST_DIR', 'CLI_DIST_DIR']);

export const parseV7RelayEnv = (env: Record<string, string | undefined>) => envSchema.safeParse(Object.fromEntries(
  Object.entries(env).filter(([name]) => name.startsWith('ZTAB_') || name.startsWith('GOOGLE_') || legacyNames.has(name)),
));

export type V7RelayConfig = z.infer<typeof envSchema>;
