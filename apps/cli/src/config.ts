import { z } from 'zod';

import { DEFAULT_API_URL } from '#core/contract/index.js';

const blankToUndefined = (value: unknown): unknown => (value === '' ? undefined : value);
const serverUrlSchema = z.url();

export const cliEnvSchema = z.object({
  ZTAB_AUDIT_ANCHOR_FILE: z.preprocess(blankToUndefined, z.string().min(1).optional()),
  ZTAB_OWNER_TOKEN_FILE: z.preprocess(blankToUndefined, z.string().min(1).optional()),
  ZTAB_SERVER: z.preprocess(blankToUndefined, serverUrlSchema.optional()),
  ZTAB_TOKEN: z.preprocess(blankToUndefined, z.string().min(1).optional()),
  ZTAB_TOKEN_FILE: z.preprocess(blankToUndefined, z.string().min(1).optional()),
});

export type CliEnv = z.output<typeof cliEnvSchema>;

export interface ResolvedCliConfig {
  server: string;
  token: string | null;
  tokenFile?: string | undefined;
  ownerTokenFile: string | null;
  auditAnchorFile: string | null;
}

export const resolveCliConfig = (input: {
  env: CliEnv;
  server?: string | undefined;
  token?: string | undefined;
}): ResolvedCliConfig => ({
  server: serverUrlSchema.parse(input.server ?? input.env.ZTAB_SERVER ?? DEFAULT_API_URL),
  token: input.token ?? input.env.ZTAB_TOKEN ?? null,
  ownerTokenFile: input.env.ZTAB_OWNER_TOKEN_FILE ?? null,
  auditAnchorFile: input.env.ZTAB_AUDIT_ANCHOR_FILE ?? null,
});

export const agentTokenFileOf = (input: { env: CliEnv; tokenFile?: string | undefined; token?: string | undefined }): string | undefined =>
  input.tokenFile ?? (input.token === undefined ? input.env.ZTAB_TOKEN_FILE : undefined);
