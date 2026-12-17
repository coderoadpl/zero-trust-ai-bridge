import type { AppError, Result } from '#core/domain/index.js';
import {
  destroyExpiredSecretVersions,
  sweepLedgerRetention,
  sweepReleaseLifecycle,
  type Clock,
  type IdGenerator,
  type LedgerRepositories,
  type ServerEnv,
} from '#core/server/index.js';

import { logError } from './logger.js';

interface SweepDeps {
  clock: Clock;
  ids: IdGenerator;
  ledgerRetentionDays: number;
  maintenance: LedgerRepositories['maintenance'];
  projects: Pick<LedgerRepositories['projects'], 'sweepExpired'>;
  secrets: Pick<LedgerRepositories['secrets'], 'destroyExpiredVersions'>;
  releases?: Pick<LedgerRepositories['releases'], 'sweepReleases'> | undefined;
}

interface SweepHandle {
  close: () => void;
}

const logged = (sweep: string, run: Promise<unknown>): void => {
  run.catch((cause: unknown) => {
    logError({ level: 'error', event: 'sweep.failed', sweep, errorName: cause instanceof Error ? cause.name : 'Error' });
  });
};

export const startProjectSweep = (
  deps: SweepDeps,
  intervalSeconds: ServerEnv['ZTAB_SWEEP_INTERVAL_SECONDS'],
): SweepHandle => {
  logged('secret_versions', destroyExpiredSecretVersions(deps, deps.clock.nowIso()));
  const interval = setInterval(() => {
    const nowIso = deps.clock.nowIso();
    logged('projects', deps.projects.sweepExpired(nowIso));
    logged('ledger_retention', sweepLedgerRetention(deps, nowIso));
    logged('secret_versions', destroyExpiredSecretVersions(deps, nowIso));
    const releases = deps.releases;
    if (releases !== undefined) logged('releases', sweepReleaseLifecycle({ releases, ids: deps.ids }, nowIso));
  }, intervalSeconds * 1000);
  return {
    close: () => {
      clearInterval(interval);
    },
  };
};


export const startBackupSweep = (
  clock: Clock,
  backup: ((nowIso: string) => Promise<Result<unknown, AppError>>) | undefined,
  intervalHours: ServerEnv['ZTAB_BACKUP_INTERVAL_HOURS'],
  lastVerifiedBackupAt: (() => string | null) | undefined,
): { close: () => Promise<void> } => {
  if (backup === undefined) return { close: () => Promise.resolve() };
  let running: Promise<void> | null = null;
  const run = () => {
    if (running !== null) return;
    running = backup(clock.nowIso()).then((result) => {
      if (!result.ok) logError({ level: 'error', event: 'sweep.failed', sweep: 'backup', code: result.error.code });
    }).catch((cause: unknown) => {
      logError({ level: 'error', event: 'sweep.failed', sweep: 'backup', errorName: cause instanceof Error ? cause.name : 'Error' });
    }).finally(() => {
      running = null;
    });
  };
  const intervalMs = intervalHours * 3_600_000;
  const last = lastVerifiedBackupAt?.() ?? null;
  const firstDelay = last === null ? intervalMs : Math.max(0, Date.parse(last) + intervalMs - Date.parse(clock.nowIso()));
  let interval: ReturnType<typeof setInterval> | undefined;
  const start = () => {
    interval = setInterval(run, intervalMs);
    run();
  };
  const first = firstDelay === 0 ? undefined : setTimeout(start, firstDelay);
  if (firstDelay === 0) start();
  return {
    close: async () => {
      clearTimeout(first);
      clearInterval(interval);
      await running;
    },
  };
};
