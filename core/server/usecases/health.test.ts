import { describe, expect, it } from 'vitest';

import { ownerHealthReport, liveness, readiness, type HealthDeps } from './health.js';

const attestation = { version: '0.1.0', sha: 'local' };
const deps = (reachable: boolean): HealthDeps => ({
  health: { pingDatabase: () => Promise.resolve(reachable) },
  attestation,
  ownerAllowRemote: false,
  ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
  auditAnchorFile: '/tmp/ztab.anchor',
  killSwitch: 'off',
  ledgerRetentionDays: 0,
  sweepIntervalSeconds: undefined,
  providerAdapters: { gmail: 'real', drive: 'real' },
  ownerAuthStatus: 'not_initialised',
});

describe('health use-cases', () => {
  it('reports liveness without touching the database', () => {
    expect(liveness(deps(false))).toEqual({
      ok: true,
      value: { status: 'ok', version: '0.1.0', sha: 'local' },
    });
  });

  it('reports readiness when the database answers', async () => {
    await expect(readiness(deps(true))).resolves.toEqual({
      ok: true,
      value: { status: 'ok', database: 'up', version: '0.1.0', sha: 'local' },
    });
  });

  it('fails readiness with the internal code when the database is down', async () => {
    const result = await readiness(deps(false));
    expect(result.ok).toBe(false);
    expect(result.ok ? null : result.error.code).toBe('internal');
  });

  it('reports the database status and the remote-owner override on the compat route', async () => {
    await expect(ownerHealthReport({ ...deps(false), ownerAllowRemote: true })).resolves.toEqual({
      ok: true,
      value: {
        status: 'ok',
        database: 'down',
        ownerAllowRemote: true,
        ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
        auditAnchor: 'configured',
        killSwitch: 'off',
        retentionDays: 0,
        sweepIntervalSeconds: null,
        warnings: ['ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from peers in 127.0.0.0/8,::1/128'],
        providerAdapter: 'real',
        providerAdapters: { gmail: 'real', drive: 'real' },
        ownerAuth: 'not_initialised',
        globalLimiter: 'shared',
        version: '0.1.0',
        sha: 'local',
      },
    });
  });

  it('reports a mailbox served by the in-memory fake', async () => {
    await expect(ownerHealthReport({ ...deps(true), providerAdapters: { gmail: 'real', drive: 'fake' } })).resolves.toMatchObject({
      ok: true,
      value: { providerAdapter: 'fake', providerAdapters: { gmail: 'real', drive: 'fake' }, warnings: [] },
    });
  });

  it('reports incident-control and retention warnings', async () => {
    await expect(
      ownerHealthReport({
        ...deps(true),
        auditAnchorFile: undefined,
        killSwitch: 'true',
        ledgerRetentionDays: 30,
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        auditAnchor: 'off',
        killSwitch: 'agent-writes',
        retentionDays: 30,
        warnings: [
          'ZTAB_AUDIT_ANCHOR_FILE is off: the chain head lives only among the rows it protects',
          'ZTAB_KILL_SWITCH=agent-writes is engaged',
          'ZTAB_LEDGER_RETENTION_DAYS is set but ZTAB_SWEEP_INTERVAL_SECONDS is off',
        ],
      },
    });
  });
});
