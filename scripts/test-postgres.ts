import { spawn } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import EmbeddedPostgres from 'embedded-postgres';

const rootDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const vitestBin = join(rootDir, 'node_modules/.bin/vitest');
const lanePorts = { first: 47_400, last: 47_499 } as const;
const laneUser = 'ztab';
const laneDatabase = 'ztab';

const portIsFree = (port: number): Promise<boolean> =>
  new Promise((resolve) => {
    const probe = createServer();
    probe.once('error', () => {
      resolve(false);
    });
    probe.listen(port, '127.0.0.1', () => {
      probe.close(() => {
        resolve(true);
      });
    });
  });

const pickLanePort = async (): Promise<number> => {
  const span = lanePorts.last - lanePorts.first + 1;
  const offset = randomInt(span);
  for (let step = 0; step < span; step += 1) {
    const port = lanePorts.first + ((offset + step) % span);
    if (await portIsFree(port)) return port;
  }
  throw new Error(`No free port in ${lanePorts.first}-${lanePorts.last}`);
};

const runStep = (label: string, command: string, args: readonly string[], env: NodeJS.ProcessEnv): Promise<number> =>
  new Promise((resolve) => {
    console.log(`test:postgres: ${label}`);
    const child = spawn(command, args, { cwd: rootDir, env: { ...process.env, ...env }, stdio: 'inherit' });
    child.once('error', (cause) => {
      console.error(`test:postgres: ${label} failed to start: ${cause.message}`);
      resolve(1);
    });
    child.once('close', (code) => {
      resolve(code ?? 1);
    });
  });

const tempDir = await mkdtemp(join(tmpdir(), 'ztab-postgres-'));
const postgresLog: string[] = [];
const port = await pickLanePort();
const password = randomBytes(24).toString('base64url');
const postgres = new EmbeddedPostgres({
  databaseDir: join(tempDir, 'data'),
  port,
  user: laneUser,
  password,
  authMethod: 'scram-sha-256',
  persistent: false,
  postgresFlags: ['-c', 'listen_addresses=127.0.0.1', '-c', 'unix_socket_directories='],
  onLog: (message) => {
    postgresLog.push(message);
  },
  onError: (message) => {
    postgresLog.push(String(message));
  },
});

let started = false;
let cleaned: Promise<void> | undefined;
const cleanUp = (): Promise<void> => {
  cleaned ??= (async () => {
    if (started) {
      await postgres.stop().catch((cause: unknown) => {
        console.error(`test:postgres: stopping Postgres failed: ${String(cause)}`);
      });
    }
    await rm(tempDir, { recursive: true, force: true });
  })();
  return cleaned;
};

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    void cleanUp().finally(() => process.exit(130));
  });
}

let exitCode = 1;
try {
  await postgres.initialise();
  await postgres.start();
  started = true;
  await postgres.createDatabase(laneDatabase);
  console.log(`test:postgres: Postgres up on 127.0.0.1:${port}`);
  const env = {
    ZTAB_DB_DRIVER: 'postgres',
    ZTAB_MASTER_KEY: randomBytes(32).toString('base64'),
    DATABASE_URL: `postgres://${laneUser}:${encodeURIComponent(password)}@127.0.0.1:${port}/${laneDatabase}`,
  };
  exitCode = await runStep('db:migrate', 'pnpm', ['run', 'db:migrate'], env);
  if (exitCode === 0) {
    exitCode = await runStep('vitest postgres project', vitestBin, ['run', '--project', 'postgres', '--no-file-parallelism'], {
      ...env,
      ZTAB_POSTGRES_LANE: '1',
    });
  }
} catch (cause) {
  console.error(`test:postgres: ${cause instanceof Error ? cause.message : 'Postgres failed to start'}`);
  console.error(postgresLog.join(''));
} finally {
  await cleanUp();
}
console.log(`test:postgres: ${exitCode === 0 ? 'green' : 'failed'}; Postgres stopped and ${tempDir} removed`);
process.exit(exitCode);
