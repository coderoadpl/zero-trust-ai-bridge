import { randomUUID } from 'node:crypto';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb } from '#adapters/db/client.js';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';
import { conflict, err, internal, ok, validation, type AppError, type Result } from '#core/domain/index.js';

import { parseEnv } from './env.js';
import { assertServerLockNotLive } from './server-lock.js';

interface OwnerResetOptions {
  env?: NodeJS.ProcessEnv;
  argv?: readonly string[];
}

const resetArgs = (argv: readonly string[]): Result<{ force: boolean }, AppError> => {
  const force = argv.includes('--force');
  const unknown = argv.find((arg) => arg !== '--force');
  return unknown === undefined ? ok({ force }) : err(validation(`Unknown owner:reset option ${unknown}`));
};

export const ownerReset = async (options: OwnerResetOptions = {}): Promise<Result<{ resetAt: string }, AppError>> => {
  const args = resetArgs(options.argv ?? process.argv.slice(2));
  if (!args.ok) return args;
  const parsed = parseEnv(options.env ?? process.env);
  if (!parsed.success) return err(validation('Invalid server environment', parsed.error.issues));
  const env = parsed.data;
  if (env.ZTAB_DB_DRIVER === 'postgres' && !args.value.force) {
    return err(conflict('owner:reset requires --force under ZTAB_DB_DRIVER=postgres'));
  }
  const stopped = await assertServerLockNotLive(env.ZTAB_DB_PATH);
  if (!stopped.ok) return stopped;
  const resetAt = new Date().toISOString();
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.repositories.ownerAuth.reset({
      revokedAt: resetAt,
      auditEvent: {
        id: randomUUID(),
        at: resetAt,
        actor: { kind: 'system' },
        action: 'owner.reset',
        subject: {},
        callKind: null,
        payload: { driver: env.ZTAB_DB_DRIVER },
      },
    });
  } catch {
    await db.close();
    return err(internal('Owner reset failed'));
  }
  await db.close();
  return ok({ resetAt });
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await ownerReset();
  if (result.ok) {
    process.stdout.write(`Owner authentication reset at ${result.value.resetAt}\n`);
    process.exit(0);
  }
  process.stderr.write(`error(${result.error.code}): ${result.error.message}\n`);
  process.exit(EXIT_CODE_BY_ERROR_CODE[result.error.code]);
}
