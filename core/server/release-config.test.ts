import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { releaseLimitsFrom, releaseSwitchOn, serverEnvSchema, SERVER_ENV_KEYS } from './config.js';

const masterKey = Buffer.alloc(32).toString('base64');

describe('ZTAB_RELEASE_ENABLED', () => {
  it('is a server key that leaves release off unless it is the literal true', () => {
    expect(SERVER_ENV_KEYS).toContain('ZTAB_RELEASE_ENABLED');
    const switchFor = (raw: Record<string, string>): boolean => releaseSwitchOn(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ...raw }));
    expect(switchFor({})).toBe(false);
    expect(switchFor({ ZTAB_RELEASE_ENABLED: '' })).toBe(false);
    expect(switchFor({ ZTAB_RELEASE_ENABLED: 'false' })).toBe(false);
    expect(switchFor({ ZTAB_RELEASE_ENABLED: 'true' })).toBe(true);
    for (const value of ['TRUE', '1', 'yes', 'on']) {
      expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_RELEASE_ENABLED: value }).success).toBe(false);
    }
  });

  it('is documented off in .env.example', () => {
    const lines = readFileSync(new URL('../../.env.example', import.meta.url), 'utf8').split('\n');
    expect(lines.filter((line) => line.startsWith('ZTAB_RELEASE_ENABLED='))).toEqual(['ZTAB_RELEASE_ENABLED=false']);
  });
});

describe('release limits', () => {
  it('defaults the lease bound to 28 800 s and the daily bucket to 500, and refuses a lease bound under a minute', () => {
    const limitsFor = (raw: Record<string, string>) => releaseLimitsFrom(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ...raw }));
    expect(SERVER_ENV_KEYS).toEqual(expect.arrayContaining(['ZTAB_RELEASE_MAX_LEASE_SECONDS', 'ZTAB_RELEASE_DEFAULT_PER_DAY']));
    expect(limitsFor({})).toEqual({ maxLeaseSeconds: 28_800, defaultPerDay: 500 });
    expect(limitsFor({ ZTAB_RELEASE_MAX_LEASE_SECONDS: '', ZTAB_RELEASE_DEFAULT_PER_DAY: '' })).toEqual({ maxLeaseSeconds: 28_800, defaultPerDay: 500 });
    expect(limitsFor({ ZTAB_RELEASE_MAX_LEASE_SECONDS: '3600', ZTAB_RELEASE_DEFAULT_PER_DAY: '20' })).toEqual({ maxLeaseSeconds: 3600, defaultPerDay: 20 });
    for (const raw of [{ ZTAB_RELEASE_MAX_LEASE_SECONDS: '59' }, { ZTAB_RELEASE_DEFAULT_PER_DAY: '0' }, { ZTAB_RELEASE_DEFAULT_PER_DAY: 'many' }]) {
      expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ...raw }).success).toBe(false);
    }
  });

  it('is documented with its defaults in .env.example', () => {
    const lines = readFileSync(new URL('../../.env.example', import.meta.url), 'utf8').split('\n');
    expect(lines.filter((line) => line.startsWith('ZTAB_RELEASE_MAX_LEASE_SECONDS=') || line.startsWith('ZTAB_RELEASE_DEFAULT_PER_DAY='))).toEqual([
      'ZTAB_RELEASE_MAX_LEASE_SECONDS=28800',
      'ZTAB_RELEASE_DEFAULT_PER_DAY=500',
    ]);
  });
});
