import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { acquireServerLock, assertServerLockNotLive, serverLockPath } from './server-lock.js';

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
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(`${String(process.pid)}\n`);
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

  it('treats the current pid as a stale lock', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-self-lock-'));
    try {
      await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
      const lock = await acquireServerLock(dataDir);
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(`${String(process.pid)}\n`);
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
        acquireServerLock(dataDir, process.pid, async () => {
          await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
        }),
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
      await expect(readFile(serverLockPath(dataDir), 'utf8')).resolves.toBe(`${String(process.pid)}\n`);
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
});
