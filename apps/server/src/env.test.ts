import { readFileSync } from 'node:fs';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { SERVER_ENV_KEYS } from '#core/server/index.js';

import { loadEnv, parseEnv } from './env.js';

const masterKey = Buffer.alloc(32).toString('base64');
const originalEnv = process.env;

const exampleEnv = (): Record<string, string> =>
  Object.fromEntries(
    readFileSync('.env.example', 'utf8')
      .split('\n')
      .filter((line) => line.trim() !== '' && !line.startsWith('#'))
      .map((line) => {
        const separator = line.indexOf('=');
        return [line.slice(0, separator), line.slice(separator + 1)];
      }),
  );

afterEach(() => {
  process.env = originalEnv;
  vi.restoreAllMocks();
});

describe('parseEnv', () => {
  it('applies the PGlite defaults when encryption key material is present', () => {
    const parsed = parseEnv({ ZTAB_MASTER_KEY: masterKey });
    expect(parsed.success && parsed.data.ZTAB_DB_DRIVER).toBe('pglite');
  });

  it('refuses to boot without encryption key material', () => {
    expect(parseEnv({}).success).toBe(false);
  });

  it('refuses the postgres driver without a connection string', () => {
    expect(parseEnv({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres' }).success).toBe(false);
  });

  it('parses .env.example without enabling the remote owner override', () => {
    const parsed = parseEnv({ ...exampleEnv(), ZTAB_MASTER_KEY: masterKey });

    expect(parsed.success).toBe(true);
    expect(parsed.success && parsed.data.ZTAB_OWNER_ALLOW_REMOTE).toBe(false);
  });

  it('documents every server environment key in .env.example', () => {
    const documented = new Set(Object.keys(exampleEnv()));
    const undocumented = SERVER_ENV_KEYS.filter((key) => !documented.has(key));

    expect(undocumented).toEqual([]);
  });

  it('loads the process environment and exits on invalid input', () => {
    process.env = { ZTAB_MASTER_KEY: masterKey };
    expect(loadEnv()).toMatchObject({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'pglite' });

    process.env = {};
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });

    expect(() => loadEnv()).toThrow('exit');
    expect(exit).toHaveBeenCalledWith(1);
  });
});
