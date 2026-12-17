import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb } from '#adapters/db/client.js';
import { migrate } from '#adapters/db/migrate.js';
import { initialiseOwner, serverEnvSchema } from '#core/server/index.js';

import { compose } from './composition.js';
import { ownerReset } from './owner-reset.js';
import { serverLockPath } from './server-lock.js';

const masterKey = Buffer.alloc(32).toString('base64');
const ownerResetModulePath = join(dirname(fileURLToPath(import.meta.url)), 'owner-reset.ts');

const importOwnerResetEntrypoint = async () => {
  vi.resetModules();
  return import('./owner-reset.js');
};

describe('owner:reset', () => {
  it('rejects unknown arguments and invalid environments', async () => {
    await expect(ownerReset({ argv: ['--bogus'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(ownerReset({ env: {}, argv: ['--force'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('refuses when the server lock names a live pid', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-owner-reset-live-'));
    const livePid = process.pid + 1;
    const kill = vi.spyOn(process, 'kill').mockImplementation((pid) => {
      if (pid === livePid) return true;
      return true;
    });
    try {
      await writeFile(serverLockPath(dataDir), `${String(livePid)}\n`, { mode: 0o600 });
      await expect(ownerReset({ env: { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir } })).resolves.toMatchObject({
        ok: false,
        error: { code: 'conflict' },
      });
    } finally {
      kill.mockRestore();
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('refuses postgres without force before opening the database', async () => {
    const result = await ownerReset({
      env: {
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DB_DRIVER: 'postgres',
        DATABASE_URL: 'postgres://user:pass@127.0.0.1:47432/ztab',
      },
    });
    const parsed = z
      .object({
        ok: z.literal(false),
        error: z.object({ code: z.literal('conflict'), message: z.string() }),
      })
      .parse(result);
    expect(parsed.error.message).toContain('--force');
  });

  it('normalizes reset repository failures', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-owner-reset-unmigrated-'));
    try {
      await expect(ownerReset({ env: { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir } })).resolves.toMatchObject({
        ok: false,
        error: { code: 'internal' },
      });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('revokes owner state and allows the next boot to initialise again', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-owner-reset-'));
    const rawEnv = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ZTAB_DRIVE_ADAPTER: 'fake' };
    const env = serverEnvSchema.parse(rawEnv);
    await migrate(env);
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.repositories.ownerAuth.replaceSetupCode({ codeHash: sha256Hasher.sha256Hex('ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12'), createdAt: new Date().toISOString() });
      await expect(
        db.repositories.ownerAuth.initialise({
          codeHash: sha256Hasher.sha256Hex('ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12'),
          token: {
            id: '00000000-0000-4000-8000-0000000d0001',
            tokenHash: sha256Hasher.sha256Hex('owner-token'),
            createdAt: new Date().toISOString(),
            lastUsedAt: null,
            revokedAt: null,
          },
          consumedAt: new Date().toISOString(),
          auditEvent: {
            id: '00000000-0000-4000-8000-0000000d0002',
            at: new Date().toISOString(),
            actor: { kind: 'system' },
            action: 'owner.initialised',
            subject: {},
            callKind: null,
            payload: {},
          },
        }),
      ).resolves.toMatchObject({ ok: true });
      await expect(db.repositories.ownerAuth.hasActiveToken()).resolves.toBe(true);
    } finally {
      await db.close();
    }

    try {
      await expect(ownerReset({ env: rawEnv })).resolves.toMatchObject({ ok: true });
      const deps = await compose(env);
      try {
        const setupCode = (await readFile(join(dataDir, 'owner-setup-code'), 'utf8')).trim();
        await expect(initialiseOwner(deps, { setupCode })).resolves.toMatchObject({ ok: true });
        await expect(deps.ownerAuth.hasActiveToken()).resolves.toBe(true);
      } finally {
        await deps.close();
      }
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('maps the command entrypoint to taxonomy exit codes', async () => {
    const originalArgv = process.argv;
    const originalEnv = process.env;
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });
    try {
      process.argv = ['node', ownerResetModulePath, '--bogus'];
      await expect(importOwnerResetEntrypoint()).rejects.toThrow('exit');
      expect(stderr).toHaveBeenCalledWith(expect.stringContaining('error(validation)'));
      expect(exit).toHaveBeenCalledWith(2);

      vi.clearAllMocks();
      process.env = {
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DB_DRIVER: 'postgres',
        DATABASE_URL: 'postgres://user:pass@127.0.0.1:47432/ztab',
      };
      process.argv = ['node', ownerResetModulePath];
      await expect(importOwnerResetEntrypoint()).rejects.toThrow('exit');
      expect(stderr).toHaveBeenCalledWith(expect.stringContaining('error(conflict)'));
      expect(exit).toHaveBeenCalledWith(6);
    } finally {
      process.argv = originalArgv;
      process.env = originalEnv;
      stderr.mockRestore();
      exit.mockRestore();
    }
  });

  it('maps internal command entrypoint failures to exit 10', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-owner-reset-entry-internal-'));
    const originalArgv = process.argv;
    const originalEnv = process.env;
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });
    try {
      process.env = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir };
      process.argv = ['node', ownerResetModulePath];
      await expect(importOwnerResetEntrypoint()).rejects.toThrow('exit');
      expect(stderr).toHaveBeenCalledWith(expect.stringContaining('error(internal)'));
      expect(exit).toHaveBeenCalledWith(10);
    } finally {
      process.argv = originalArgv;
      process.env = originalEnv;
      stderr.mockRestore();
      exit.mockRestore();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('prints the reset timestamp from the command entrypoint', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-owner-reset-entry-'));
    const rawEnv = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ZTAB_DRIVE_ADAPTER: 'fake' };
    const originalArgv = process.argv;
    const originalEnv = process.env;
    const stdout = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });
    try {
      await migrate(serverEnvSchema.parse(rawEnv));
      process.env = rawEnv;
      process.argv = ['node', ownerResetModulePath];
      await expect(importOwnerResetEntrypoint()).rejects.toThrow('exit');
      expect(stdout).toHaveBeenCalledWith(expect.stringContaining('Owner authentication reset at '));
      expect(exit).toHaveBeenCalledWith(0);
    } finally {
      process.argv = originalArgv;
      process.env = originalEnv;
      stdout.mockRestore();
      exit.mockRestore();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);
});
