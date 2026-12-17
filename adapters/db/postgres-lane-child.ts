import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';

import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { serverEnvSchema } from '#core/server/index.js';

import { createDb, type DbHandle } from './client.js';

const commandSchema = z.discriminatedUnion('mode', [
  z.object({ mode: z.literal('lock'), projectId: z.uuid() }),
  z.object({ mode: z.literal('limit'), limit: z.number().int().positive(), attempts: z.number().int().positive(), nowIso: z.iso.datetime() }),
]);

type Command = z.infer<typeof commandSchema>;

const stdinLines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();

const awaitSignal = async (expected: string): Promise<void> => {
  const next = await stdinLines.next();
  if (next.done === true || next.value !== expected) throw new Error(`Expected the ${expected} signal on stdin`);
};

const emit = (message: Record<string, unknown>): void => {
  process.stdout.write(`${JSON.stringify(message)}\n`);
};

const runCommand = async (db: DbHandle, command: Command): Promise<unknown> => {
  if (command.mode === 'lock') {
    return db.repositories.projects.withExecutionLock(command.projectId, async () => {
      emit({ event: 'running' });
      await awaitSignal('release');
      return 'executed';
    });
  }
  const outcomes = await Promise.all(
    Array.from({ length: command.attempts }, () =>
      db.globalRateLimits.consume({ bucket: 'global_requests_per_minute', limit: command.limit, nowIso: command.nowIso }),
    ),
  );
  return {
    granted: outcomes.filter((outcome) => outcome.ok).length,
    limited: outcomes.flatMap((outcome) => (outcome.ok ? [] : [outcome.error.code])),
  };
};

const command = commandSchema.parse(JSON.parse(process.argv[2] ?? '{}'));
const masterKey = randomBytes(32).toString('base64');
const env = serverEnvSchema.parse({
  ZTAB_MASTER_KEY: masterKey,
  ZTAB_DB_DRIVER: 'postgres',
  DATABASE_URL: process.env.DATABASE_URL,
});
const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
try {
  await db.health.pingDatabase();
  emit({ event: 'ready' });
  await awaitSignal('go');
  emit({ event: 'result', result: await runCommand(db, command) });
} finally {
  await db.close();
  process.stdin.destroy();
}
