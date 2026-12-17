import { serverEnvSchema, type ServerEnv } from '#core/server/index.js';

import { logError } from './logger.js';

export const parseEnv = (source: NodeJS.ProcessEnv = process.env) =>
  serverEnvSchema.safeParse(source);

export const loadEnv = (): ServerEnv => {
  const parsed = parseEnv();
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
      .join('\n');
    logError({ level: 'error', event: 'server.env.invalid', message: `Invalid environment:\n${issues}` });
    process.exit(1);
  }
  return parsed.data;
};
