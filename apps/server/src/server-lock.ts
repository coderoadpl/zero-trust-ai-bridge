import { constants } from 'node:fs';
import { mkdir, open, readFile, rm, unlink } from 'node:fs/promises';
import { join } from 'node:path';

import { conflict, ok, type AppError, type Result } from '#core/domain/index.js';

const lockFileName = '.ztab-server.lock';

export const serverLockPath = (dataDir: string): string => join(dataDir, lockFileName);

const pidFromLock = (content: string): number | null => {
  const parsed = Number.parseInt(content.trim(), 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
};

const pidIsLive = (pid: number): boolean => {
  if (pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ESRCH') return false;
    return true;
  }
};

const liveLockRemedy = (path: string, pid: number): string => `if pid ${String(pid)} is not a zero-trust-ai-bridge server, delete ${path} and retry`;

const writeLockFile = async (path: string, pid: number): Promise<boolean> => {
  try {
    const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try {
      await handle.writeFile(`${String(pid)}\n`);
    } finally {
      await handle.close();
    }
    return true;
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'EEXIST') return false;
    throw cause;
  }
};

export const assertServerLockNotLive = async (dataDir: string): Promise<Result<void, AppError>> => {
  const path = serverLockPath(dataDir);
  let content: string;
  try {
    content = await readFile(path, 'utf8');
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') return ok(undefined);
    throw cause;
  }
  const pid = pidFromLock(content);
  return pid !== null && pidIsLive(pid)
    ? {
        ok: false,
        error: conflict(`Server lock ${path} is held by live pid ${String(pid)}; ${liveLockRemedy(path, pid)}`, {
          lockPath: path,
          pid,
          remedy: liveLockRemedy(path, pid),
        }),
      }
    : ok(undefined);
};

export const acquireServerLock = async (
  dataDir: string,
  pid = process.pid,
  afterStaleLockRemoved?: () => Promise<void>,
): Promise<{ path: string; release: () => Promise<void> }> => {
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const path = serverLockPath(dataDir);
  if (!(await writeLockFile(path, pid))) {
    const stopped = await assertServerLockNotLive(dataDir);
    if (!stopped.ok) throw new Error(stopped.error.message);
    await rm(path, { force: true });
    await afterStaleLockRemoved?.();
    if (!(await writeLockFile(path, pid))) throw new Error(`Server lock ${path} was acquired by another process`);
  }
  return {
    path,
    release: async () => {
      let content = '';
      try {
        content = await readFile(path, 'utf8');
      } catch (cause) {
        if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') return;
        throw cause;
      }
      if (pidFromLock(content) === pid) await unlink(path);
    },
  };
};
