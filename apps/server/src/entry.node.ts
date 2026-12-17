import type { ServerType } from '@hono/node-server';

import { MigrationPreflightError } from '#adapters/db/migrate.js';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';

import { syncAuditAnchor } from './anchor.js';
import { createBridgeListener } from './listener.node.js';
import { compose } from './composition.js';
import { loadEnv } from './env.js';
import { logError, logInfo, logWarn } from './logger.js';
import { acquireServerLock } from './server-lock.js';
import { startBackupSweep, startProjectSweep } from './sweeper.js';
import { readWebIndex, webBuildMatchesBasePath } from './web-build.js';

class WebBuildMismatch extends Error {}

const servers: ServerType[] = [];
const abort = () => {
  logError({ level: 'error', event: 'server.unexpected_termination' });
  process.exit(1);
};
process.once('uncaughtException', abort);
process.once('unhandledRejection', abort);

let stage: 'environment' | 'web' | 'lock' | 'dependencies' | 'audit' | 'listen' = 'environment';
let serverLock: Awaited<ReturnType<typeof acquireServerLock>> | null = null;

try {
  const env = loadEnv();
  stage = 'web';
  const webBuild = webBuildMatchesBasePath(await readWebIndex(env.WEB_DIST_DIR), env.ZTAB_PUBLIC_BASE_PATH);
  if (!webBuild.ok) throw new WebBuildMismatch();
  stage = 'lock';
  serverLock = await acquireServerLock(env.ZTAB_DB_PATH);
  if (env.ZTAB_OWNER_ALLOW_REMOTE) {
    logWarn({
      level: 'warn',
      event: 'server.warning',
      message: `ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from peers in ${env.ZTAB_OWNER_PEER_ALLOWLIST}`,
    });
  }
  if (env.ZTAB_AUDIT_ANCHOR_FILE === undefined) {
    logWarn({
      level: 'warn',
      event: 'server.warning',
      message: 'ZTAB_AUDIT_ANCHOR_FILE is off: the chain head lives only among the rows it protects',
    });
  }
  if (env.ZTAB_KILL_SWITCH !== 'off') {
    logWarn({ level: 'warn', event: 'server.warning', message: `ZTAB_KILL_SWITCH=${env.ZTAB_KILL_SWITCH} is engaged` });
  }
  stage = 'dependencies';
  const deps = await compose(env);
  stage = 'audit';
  await syncAuditAnchor(deps, env.ZTAB_AUDIT_ANCHOR_FILE);
  stage = 'listen';
  const listeners = env.ZTAB_LISTENERS ?? [{ name: 'combined', host: env.ZTAB_HOST, port: env.ZTAB_PORT } as const];
  for (const listener of listeners) {
    const server = createBridgeListener(deps, listener.name, env.WEB_DIST_DIR);
    servers.push(server);
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(listener.port, listener.host, () => {
        server.off('error', reject);
        resolve();
      });
    });
  }
  logInfo({ level: 'info', event: 'audit.head', seq: deps.auditHead.seq, hash: deps.auditHead.hash });
  for (const listener of listeners) {
    logInfo({ level: 'info', event: 'server.listening', url: `http://${listener.host}:${String(listener.port)}` });
  }
  const sweep = startProjectSweep(deps, env.ZTAB_SWEEP_INTERVAL_SECONDS);

  const backupSweep = startBackupSweep(deps.clock, deps.scheduledBackup, env.ZTAB_BACKUP_INTERVAL_HOURS, deps.lastVerifiedBackupAt);

  const shutdown = async (): Promise<void> => {
    sweep.close();
    deps.eventBus.shutdown();
    for (const server of servers) server.close();
    await backupSweep.close();
    await deps.close();
    await serverLock?.release();
    process.exit(0);
  };

  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
} catch (cause) {
  for (const server of servers) server.close();
  await serverLock?.release();
  logError({
    level: 'error',
    event: 'server.boot_failed',
    stage,
    ...(cause instanceof MigrationPreflightError ? { code: cause.code, message: cause.message } : {}),
    ...(cause instanceof WebBuildMismatch ? { message: 'The web build serves its assets under another base path; rebuild it or set ZTAB_PUBLIC_BASE_PATH' } : {}),
  });
  process.exit(cause instanceof MigrationPreflightError ? EXIT_CODE_BY_ERROR_CODE[cause.code] : 1);
}
