import { describe, expect, it } from 'vitest';

import { ok, type Credential } from '#core/domain/index.js';

import { createBackup, listBackups } from './backups.js';

type BackupDeps = Parameters<typeof createBackup>[0];

const now = '2026-09-22T08:00:00.000Z';
const owner = { actor: { kind: 'owner', authId: 'owner-token' } } as const;
const agentCredential: Credential = {
  id: '00000000-0000-4000-8000-000000000001',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000002',
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const manifest = {
  format: 'ztab-backup/1',
  createdAt: now,
  appVersion: '0.1.0',
  commit: 'local',
  dbDriver: 'pglite',
  archiveFile: 'pgdata.tar.gz',
  archiveSha256: 'a'.repeat(64),
  archiveBytes: 10,
  auditHead: { seq: 1, hash: 'head' },
  migrationsHead: 'migration',
  masterKeyKid: 'kid',
  anchorFile: 'audit.anchor',
  anchorSha256: 'b'.repeat(64),
} as const;

const deps = (): BackupDeps => ({
  clock: { nowIso: () => now },
  backups: {
    create: (input) => Promise.resolve(ok({ directory: `/backups/${input.nowIso}`, manifest })),
    list: () => Promise.resolve(ok({ backups: [{ directory: '/backups/one', manifest }] })),
  },
});

describe('backup use-cases', () => {
  it('creates and lists backups for an owner', async () => {
    await expect(createBackup(deps(), owner)).resolves.toMatchObject({ ok: true, value: { manifest } });
    await expect(listBackups(deps(), owner)).resolves.toMatchObject({ ok: true, value: { backups: [{ manifest }] } });
  });

  it('requires ops manage capability', async () => {
    const ctx = { actor: { kind: 'agent', credential: agentCredential } } as const;
    await expect(createBackup(deps(), ctx)).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    await expect(listBackups(deps(), ctx)).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });
});
