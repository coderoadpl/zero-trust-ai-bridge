import { constants } from 'node:fs';
import { mkdir, open, readFile, readlink, rm, stat, unlink, utimes } from 'node:fs/promises';
import { join } from 'node:path';

import { conflict, ok, type AppError, type Result } from '#core/domain/index.js';

const lockFileName = '.ztab-server.lock';

export const serverLockLease = { refreshMs: 10_000, staleMs: 60_000 } as const;

export const serverLockPath = (dataDir: string): string => join(dataDir, lockFileName);

const hasCode = (cause: unknown, code: string): boolean => cause instanceof Error && 'code' in cause && cause.code === code;

const scopePattern = /^[0-9a-f-]{36}\.[0-9]+$/u;

export const currentProcessScope = async (): Promise<string | null> => {
  try {
    const boot = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
    const namespace = /^pid:\[([0-9]+)\]$/u.exec(await readlink('/proc/self/ns/pid'))?.[1];
    const scope = `${boot}.${namespace ?? ''}`;
    return scopePattern.test(scope) ? scope : null;
  } catch (cause) {
    if (hasCode(cause, 'ENOENT')) return null;
    throw cause;
  }
};

type LockOwner = { pid: number; scope: string | null };

const ownerFromLock = (content: string): LockOwner | null => {
  const [pidField, scopeField] = content.trim().split(' ');
  const pid = Number.parseInt(pidField ?? '', 10);
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  return { pid, scope: scopeField !== undefined && scopePattern.test(scopeField) ? scopeField : null };
};

const lockContent = (owner: LockOwner): string => `${owner.scope === null ? String(owner.pid) : `${String(owner.pid)} ${owner.scope}`}\n`;

const pidIsLive = (pid: number): boolean => {
  if (pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    return !hasCode(cause, 'ESRCH');
  }
};

const liveLockRemedy = (path: string, pid: number): string => `if pid ${String(pid)} is not a zero-trust-ai-bridge server, delete ${path} and retry`;

const foreignLockRemedy = (path: string): string =>
  `it is treated as stale ${String(serverLockLease.staleMs / 1000)}s after its last refresh; if no zero-trust-ai-bridge server uses this data directory, delete ${path} and retry`;

const writeLockFile = async (path: string, owner: LockOwner): Promise<boolean> => {
  try {
    const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try {
      await handle.writeFile(lockContent(owner));
    } finally {
      await handle.close();
    }
    return true;
  } catch (cause) {
    if (hasCode(cause, 'EEXIST')) return false;
    throw cause;
  }
};

const foreignLeaseIsFresh = async (path: string, now: () => number): Promise<boolean> =>
  now() - (await stat(path)).mtimeMs < serverLockLease.staleMs;

export const assertServerLockNotLive = async (dataDir: string, now: () => number = Date.now): Promise<Result<void, AppError>> => {
  const path = serverLockPath(dataDir);
  let content: string;
  try {
    content = await readFile(path, 'utf8');
  } catch (cause) {
    if (hasCode(cause, 'ENOENT')) return ok(undefined);
    throw cause;
  }
  const owner = ownerFromLock(content);
  if (owner === null) return ok(undefined);
  if (owner.scope !== null && owner.scope !== (await currentProcessScope())) {
    return (await foreignLeaseIsFresh(path, now))
      ? {
          ok: false,
          error: conflict(`Server lock ${path} is held by pid ${String(owner.pid)} in another PID namespace; ${foreignLockRemedy(path)}`, {
            lockPath: path,
            pid: owner.pid,
            remedy: foreignLockRemedy(path),
          }),
        }
      : ok(undefined);
  }
  return pidIsLive(owner.pid)
    ? {
        ok: false,
        error: conflict(`Server lock ${path} is held by live pid ${String(owner.pid)}; ${liveLockRemedy(path, owner.pid)}`, {
          lockPath: path,
          pid: owner.pid,
          remedy: liveLockRemedy(path, owner.pid),
        }),
      }
    : ok(undefined);
};

const raise = (cause: unknown): void => {
  queueMicrotask(() => {
    throw cause;
  });
};

export type ServerLockOptions = {
  pid?: number;
  afterStaleLockRemoved?: () => Promise<void>;
  now?: () => number;
  onLeaseLost?: (cause: unknown) => void;
};

export const acquireServerLock = async (
  dataDir: string,
  { pid = process.pid, afterStaleLockRemoved, now = Date.now, onLeaseLost = raise }: ServerLockOptions = {},
): Promise<{ path: string; release: () => Promise<void> }> => {
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const path = serverLockPath(dataDir);
  const owner = { pid, scope: await currentProcessScope() };
  if (!(await writeLockFile(path, owner))) {
    const stopped = await assertServerLockNotLive(dataDir, now);
    if (!stopped.ok) throw new Error(stopped.error.message);
    await rm(path, { force: true });
    await afterStaleLockRemoved?.();
    if (!(await writeLockFile(path, owner))) throw new Error(`Server lock ${path} was acquired by another process`);
  }
  let held = true;
  const refresh = async () => {
    const at = new Date(now());
    await utimes(path, at, at);
  };
  await refresh();
  const timer = setInterval(() => {
    refresh().catch((cause: unknown) => {
      if (held) onLeaseLost(cause);
    });
  }, serverLockLease.refreshMs);
  timer.unref();
  return {
    path,
    release: async () => {
      held = false;
      clearInterval(timer);
      let content = '';
      try {
        content = await readFile(path, 'utf8');
      } catch (cause) {
        if (hasCode(cause, 'ENOENT')) return;
        throw cause;
      }
      if (content === lockContent(owner)) await unlink(path);
    },
  };
};
