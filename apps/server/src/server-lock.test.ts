import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { acquireServerLock, assertServerLockNotLive, currentProcessScope, serverLockLease, serverLockPath } from './server-lock.js';

const ownLockContent = async (pid = process.pid) => {
  const scope = await currentProcessScope();
  return `${scope === null ? String(pid) : `${String(pid)} ${scope}`}\n`;
};

const foreignScope = async () => {
  const scope = await currentProcessScope();
  if (scope === null) throw new Error('PID namespace scope unavailable');
  const [boot, namespace] = scope.split('.');
  return `${boot ?? ''}.${namespace === '1' ? '2' : '1'}`;
};

const withDataDir = async (test: (dataDir: string) => Promise<void>) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lock-scope-'));
  try {
    await test(dataDir);
  } finally {
    vi.useRealTimers();
    await rm(dataDir, { recursive: true, force: true });
  }
};

const ageLock = async (dataDir: string, ageMs: number) => {
  const at = new Date(Date.now() - ageMs);
  await utimes(serverLockPath(dataDir), at, at);
};

describe('server lock file', () => {
  it('accepts a missing or invalid lock as stopped', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-no-lock-'));
    try {
      await expect(assertServerLockNotLive(dataDir)).resolves.toEqual({ ok: true, value: undefined });
      await writeFile(serverLockPath(dataDir), 'not-a-pid\n', { mode: 0o600 });
      await expect(assertServerLockNotLive(dataDir)).resolves.toEqual({ ok: true, value: undefined });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('writes a private pid file and removes it on release', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lock-'));
    try {
      const lock = await acquireServerLock(dataDir);
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent());
      expect((await stat(serverLockPath(dataDir))).mode & 0o777).toBe(0o600);
      await expect(assertServerLockNotLive(dataDir)).resolves.toEqual({ ok: true, value: undefined });
      await lock.release();
      await expect(stat(serverLockPath(dataDir))).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(lock.release()).resolves.toBeUndefined();
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('refuses to acquire a live lock', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-live-lock-'));
    const livePid = process.pid + 1;
    const kill = vi.spyOn(process, 'kill').mockImplementation((pid) => {
      if (pid === livePid) return true;
      return true;
    });
    try {
      await writeFile(serverLockPath(dataDir), `${String(livePid)}\n`, { mode: 0o600 });
      const remedy = `if pid ${String(livePid)} is not a zero-trust-ai-bridge server, delete ${serverLockPath(dataDir)} and retry`;
      await expect(acquireServerLock(dataDir)).rejects.toThrow(
        `Server lock ${serverLockPath(dataDir)} is held by live pid ${String(livePid)}; ${remedy}`,
      );
    } finally {
      kill.mockRestore();
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('treats the current pid in a legacy or same-namespace lock as a stale lock', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-self-lock-'));
    try {
      await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
      const lock = await acquireServerLock(dataDir);
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent());
      await lock.release();
      await writeFile(serverLockPath(dataDir), await ownLockContent(), { mode: 0o600 });
      const relock = await acquireServerLock(dataDir);
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent());
      await relock.release();
      await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
      await lock.release();
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('treats non-ESRCH pid probe failures as live', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-locked-eperm-'));
    const kill = vi.spyOn(process, 'kill').mockImplementation(() => {
      const error = new Error('operation not permitted');
      Object.defineProperty(error, 'code', { value: 'EPERM' });
      throw error;
    });
    try {
      await writeFile(serverLockPath(dataDir), '999999\n', { mode: 0o600 });
      await expect(assertServerLockNotLive(dataDir)).resolves.toMatchObject({
        ok: false,
        error: {
          code: 'conflict',
          message: `Server lock ${serverLockPath(dataDir)} is held by live pid 999999; if pid 999999 is not a zero-trust-ai-bridge server, delete ${serverLockPath(dataDir)} and retry`,
          details: {
            lockPath: serverLockPath(dataDir),
            pid: 999999,
            remedy: `if pid 999999 is not a zero-trust-ai-bridge server, delete ${serverLockPath(dataDir)} and retry`,
          },
        },
      });
    } finally {
      kill.mockRestore();
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('propagates lock file creation errors', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lock-open-error-'));
    try {
      await chmod(dataDir, 0o500);
      await expect(acquireServerLock(dataDir)).rejects.toMatchObject({ code: 'EACCES' });
    } finally {
      await chmod(dataDir, 0o700).catch(() => {});
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('refuses when a stale lock is replaced during acquisition', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lock-race-'));
    try {
      await writeFile(serverLockPath(dataDir), '2147483647\n', { mode: 0o600 });
      await expect(
        acquireServerLock(dataDir, { afterStaleLockRemoved: async () => {
          await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
        } }),
      ).rejects.toThrow(`Server lock ${serverLockPath(dataDir)} was acquired by another process`);
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('takes over a stale pid', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-stale-lock-'));
    try {
      await mkdir(dataDir, { recursive: true, mode: 0o700 });
      await writeFile(serverLockPath(dataDir), '2147483647\n', { mode: 0o600 });
      const lock = await acquireServerLock(dataDir);
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent());
      await writeFile(serverLockPath(dataDir), '2147483647\n', { mode: 0o600 });
      await lock.release();
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe('2147483647\n');
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('propagates unreadable lock paths', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-bad-lock-'));
    try {
      await mkdir(serverLockPath(dataDir));
      await expect(assertServerLockNotLive(dataDir)).rejects.toMatchObject({ code: 'EISDIR' });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('propagates release-time lock read errors', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lock-release-error-'));
    try {
      const lock = await acquireServerLock(dataDir);
      await rm(serverLockPath(dataDir), { force: true });
      await mkdir(serverLockPath(dataDir));
      await expect(lock.release()).rejects.toMatchObject({ code: 'EISDIR' });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('recovers the lock of a crashed server in the same PID namespace', () => withDataDir(async (dataDir) => {
    const scope = await currentProcessScope();
    await writeFile(serverLockPath(dataDir), `2147483647${scope === null ? '' : ` ${scope}`}\n`, { mode: 0o600 });
    const lock = await acquireServerLock(dataDir);
    await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent());
    await lock.release();
  }));

  it.each([1, process.pid])('never takes over a freshly refreshed pid %i lock from another PID namespace', (pid) => withDataDir(async (dataDir) => {
    const content = `${String(pid)} ${await foreignScope()}\n`;
    await writeFile(serverLockPath(dataDir), content, { mode: 0o600 });
    await ageLock(dataDir, serverLockLease.staleMs - 5_000);
    const kill = vi.spyOn(process, 'kill');
    await expect(acquireServerLock(dataDir)).rejects.toThrow(
      `Server lock ${serverLockPath(dataDir)} is held by pid ${String(pid)} in another PID namespace; it is treated as stale 60s after its last refresh`,
    );
    expect(kill).not.toHaveBeenCalled();
    kill.mockRestore();
    await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(content);
    await expect(assertServerLockNotLive(dataDir)).resolves.toMatchObject({ ok: false, error: { code: 'conflict', details: { pid } } });
  }));

  it('recovers a PID 1 lock left by a killed container once its lease expires', () => withDataDir(async (dataDir) => {
    await writeFile(serverLockPath(dataDir), `1 ${await foreignScope()}\n`, { mode: 0o600 });
    await ageLock(dataDir, serverLockLease.staleMs);
    await expect(assertServerLockNotLive(dataDir)).resolves.toEqual({ ok: true, value: undefined });
    const lock = await acquireServerLock(dataDir, { pid: 1 });
    await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(await ownLockContent(1));
    await lock.release();
    await expect(stat(serverLockPath(dataDir))).rejects.toMatchObject({ code: 'ENOENT' });
  }));

  it('judges a lock from a previous boot by its lease instead of a pid probe', () => withDataDir(async (dataDir) => {
    await writeFile(serverLockPath(dataDir), `1 ${randomUUID()}.1\n`, { mode: 0o600 });
    await expect(assertServerLockNotLive(dataDir)).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
    await ageLock(dataDir, serverLockLease.staleMs + 1_000);
    await expect(assertServerLockNotLive(dataDir)).resolves.toEqual({ ok: true, value: undefined });
  }));

  it('refreshes its lease while held and stops on release', () => withDataDir(async (dataDir) => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    let now = Date.parse('2026-12-01T00:00:00.000Z');
    const lost = vi.fn<(cause: unknown) => void>();
    const lock = await acquireServerLock(dataDir, { now: () => now, onLeaseLost: lost });
    expect((await stat(serverLockPath(dataDir))).mtimeMs).toBe(now);
    now += serverLockLease.refreshMs;
    await vi.advanceTimersByTimeAsync(serverLockLease.refreshMs);
    await vi.waitFor(async () => { expect((await stat(serverLockPath(dataDir))).mtimeMs).toBe(now); });
    await expect(assertServerLockNotLive(dataDir, () => now + serverLockLease.staleMs - 1)).resolves.toMatchObject({ ok: true });
    await lock.release();
    await vi.advanceTimersByTimeAsync(serverLockLease.refreshMs * 3);
    expect(lost).not.toHaveBeenCalled();
  }));

  it('reports a lease it can no longer refresh', () => withDataDir(async (dataDir) => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const lost = vi.fn<(cause: unknown) => void>();
    const lock = await acquireServerLock(dataDir, { onLeaseLost: lost });
    await rm(serverLockPath(dataDir));
    await vi.advanceTimersByTimeAsync(serverLockLease.refreshMs);
    await vi.waitFor(() => { expect(lost).toHaveBeenCalledWith(expect.objectContaining({ code: 'ENOENT' })); });
    await lock.release();
  }));
});
