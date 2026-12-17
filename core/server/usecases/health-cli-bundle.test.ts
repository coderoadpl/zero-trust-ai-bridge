import { describe, expect, it } from 'vitest';

import { healthOutputSchema, ownerHealthOutputSchema } from '#core/contract/index.js';

import { healthReport, ownerHealthReport, type HealthDeps } from './health.js';

const deps = (cliBundle?: HealthDeps['cliBundle']): HealthDeps => ({
  health: { pingDatabase: () => Promise.resolve(true) },
  attestation: { version: '0.1.0', sha: 'abc1234' },
  ownerAllowRemote: false,
  ownerPeerAllowlist: ['127.0.0.0/8'],
  auditAnchorFile: '/tmp/ztab.anchor',
  killSwitch: 'off',
  ledgerRetentionDays: 0,
  sweepIntervalSeconds: undefined,
  providerAdapters: { gmail: 'real' },
  ownerAuthStatus: 'initialised',
  ...(cliBundle === undefined ? {} : { cliBundle }),
});

const digest = 'c'.repeat(64);

describe('health and the CLI bundle', () => {
  it('carries the sha256 of the served bundle, null when none is served, and nothing without a bundle port', async () => {
    const report = async (cliBundle?: HealthDeps['cliBundle']) => {
      const result = await ownerHealthReport(deps(cliBundle));
      if (!result.ok) throw new Error(result.error.message);
      return ownerHealthOutputSchema.parse(result.value);
    };
    expect((await report({ sha256: digest })).cliBundleSha256).toBe(digest);
    expect((await report(null)).cliBundleSha256).toBeNull();
    expect(Object.keys(await report())).not.toContain('cliBundleSha256');
  });

  it('exposes only the last verified backup time and preserves null before a backup', async () => {
    const report = async (createdAt: string | null) => {
      const result = await healthReport({ ...deps(), lastVerifiedBackupAt: () => createdAt });
      if (!result.ok) throw new Error(result.error.message);
      return healthOutputSchema.parse(result.value);
    };
    expect((await report(null)).lastVerifiedBackupAt).toBeNull();
    expect((await report('2026-09-22T08:00:00.000Z')).lastVerifiedBackupAt).toBe('2026-09-22T08:00:00.000Z');
  });

  it('admits only a lowercase sha256 hex digest on the wire', () => {
    const base = { status: 'ok', version: '0.1.0', sha: 'local', database: 'up', ownerAllowRemote: false, ownerPeerAllowlist: [], auditAnchor: 'off', killSwitch: 'off', retentionDays: 0, sweepIntervalSeconds: null, warnings: [], providerAdapter: 'real', providerAdapters: {}, ownerAuth: 'initialised', globalLimiter: 'shared' };
    expect([digest, null, 'C'.repeat(64), 'c'.repeat(63)].map((cliBundleSha256) => ownerHealthOutputSchema.safeParse({ ...base, cliBundleSha256 }).success)).toEqual([true, true, false, false]);
  });
});
