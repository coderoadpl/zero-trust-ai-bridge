import { describe, expect, it } from 'vitest';

import { err, internal, ok, type AuditAction } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import type { AuditEventPlaintext, RestoreDrillPort } from '../ports.js';
import { checkDrillControl, exportCheckpoint, verifyCheckpoint } from './drill.js';

type DrillDeps = Parameters<typeof verifyCheckpoint>[0];

const createdAt = '2026-09-22T08:00:00.000Z';
const kid = 'sha256:0123456789abcdef';
const hash = (seq: number) => String(seq).repeat(64).slice(0, 64);
const event = (seq: number, action: AuditAction, at = createdAt): AuditEventPlaintext => ({
  id: `00000000-0000-4000-8000-${String(seq).padStart(12, '0')}`,
  seq, at, actor: { kind: 'owner', authId: null }, action, subject: {}, callKind: null, payload: { seq },
  payloadHash: `payload-${String(seq)}`, prevHash: `prev-${String(seq)}`, hash: hash(seq),
});

const owner: UseCaseContext = { actor: { kind: 'owner', authId: null } };
const system: UseCaseContext = { actor: { kind: 'system' } };
const checkpoint = { anchor: { seq: 2, hash: hash(2) }, createdAt, masterKeyKid: kid };
const manifest = {
  format: 'ztab-backup/1', createdAt, appVersion: '0.1.0', commit: 'local', dbDriver: 'pglite', archiveFile: 'pgdata.tar.gz',
  archiveSha256: 'a'.repeat(64), archiveBytes: 10, auditHead: checkpoint.anchor, migrationsHead: 'migration', masterKeyKid: kid,
  anchorFile: 'audit.anchor', anchorSha256: 'b'.repeat(64),
} as const;

const drill = (kids: readonly string[] = [kid]): RestoreDrillPort => {
  let call = 0;
  return {
    readVerifiedBackup: (directory) => Promise.resolve(directory === '/backups/one'
      ? ok({ directory, manifest }) : err(internal('Unreadable backup'))),
    matchesControl: (sha256) => Promise.resolve(sha256 === 'c'.repeat(64)),
    masterKeyKid: () => kids[Math.min(call++, kids.length - 1)] ?? kid,
  };
};

const deps = (rows: readonly AuditEventPlaintext[], options: { restoreDrill?: RestoreDrillPort; broken?: true } = {}): DrillDeps => ({
  ...(options.restoreDrill ? { restoreDrill: options.restoreDrill } : {}),
  auditEvents: {
    append: () => Promise.reject(new Error('unused')),
    findById: () => Promise.resolve(null),
    findBySeq: (seq) => Promise.resolve(rows.find((row) => row.seq === seq) ?? null),
    list: () => Promise.resolve(rows),
    verifyChain: () => Promise.resolve(options.broken ? err(internal('Broken audit chain'))
      : ok({ seq: rows.at(-1)?.seq ?? 0, hash: rows.at(-1)?.hash ?? '' })),
  },
});

const history = [event(1, 'backup.created'), event(2, 'credential.issued'), event(3, 'credential.issued')];

describe('restore drill use-cases', () => {
  it('refuses every drill command without the owner capability or without drill support', async () => {
    const forbidden = { ok: false, error: { code: 'forbidden' } };
    await expect(exportCheckpoint(deps(history, { restoreDrill: drill() }), system, { directory: '/backups/one' })).resolves.toMatchObject(forbidden);
    await expect(checkDrillControl(deps(history, { restoreDrill: drill() }), system, { sha256: 'c'.repeat(64) })).resolves.toMatchObject(forbidden);
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill() }), system, checkpoint)).resolves.toMatchObject(forbidden);
    const unsupported = { ok: false, error: { code: 'internal', message: 'Restore drill support is not available' } };
    await expect(exportCheckpoint(deps(history), owner, { directory: '/backups/one' })).resolves.toMatchObject(unsupported);
    await expect(checkDrillControl(deps(history), owner, { sha256: 'c'.repeat(64) })).resolves.toMatchObject(unsupported);
    await expect(verifyCheckpoint(deps(history), owner, checkpoint)).resolves.toMatchObject(unsupported);
  });

  it('exports the verified backup anchor and refuses an unreadable backup', async () => {
    await expect(exportCheckpoint(deps(history, { restoreDrill: drill() }), owner, { directory: '/backups/one' }))
      .resolves.toEqual(ok({ anchor: checkpoint.anchor, createdAt, masterKeyKid: kid }));
    await expect(exportCheckpoint(deps(history, { restoreDrill: drill() }), owner, { directory: '/backups/two' }))
      .resolves.toMatchObject({ ok: false, error: { code: 'internal', message: 'Unreadable backup' } });
  });

  it('matches only the restore control digest', async () => {
    await expect(checkDrillControl(deps(history, { restoreDrill: drill() }), owner, { sha256: 'c'.repeat(64) }))
      .resolves.toEqual(ok({ matched: true }));
    await expect(checkDrillControl(deps(history, { restoreDrill: drill() }), owner, { sha256: 'd'.repeat(64) }))
      .resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
  });

  it('accepts a checkpoint only on the recorded backup, the matching row and the restored key', async () => {
    const mismatch = { ok: false, error: { code: 'conflict', message: 'Restored audit chain does not match the checkpoint' } };
    const keyMismatch = { ok: false, error: { code: 'conflict', message: 'Checkpoint key id does not match the restored key' } };
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill() }), owner, checkpoint))
      .resolves.toEqual(ok({ seq: 3, hash: hash(3) }));
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill(['sha256:fedcba9876543210']) }), owner, checkpoint))
      .resolves.toMatchObject(keyMismatch);
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill([kid, 'sha256:fedcba9876543210']) }), owner, checkpoint))
      .resolves.toMatchObject(keyMismatch);
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill(), broken: true }), owner, checkpoint))
      .resolves.toMatchObject({ ok: false, error: { code: 'internal', message: 'Broken audit chain' } });
    await expect(verifyCheckpoint(deps(history.slice(0, 1), { restoreDrill: drill() }), owner, checkpoint)).resolves.toMatchObject(mismatch);
    await expect(verifyCheckpoint(deps(history, { restoreDrill: drill() }), owner, { ...checkpoint, anchor: { seq: 2, hash: hash(4) } }))
      .resolves.toMatchObject(mismatch);
    await expect(verifyCheckpoint(deps(history.slice(1), { restoreDrill: drill() }), owner, checkpoint)).resolves.toMatchObject(mismatch);
    await expect(verifyCheckpoint(deps([event(1, 'backup.created', '2026-09-22T07:00:00.000Z'), ...history.slice(1)],
      { restoreDrill: drill() }), owner, checkpoint)).resolves.toMatchObject(mismatch);
  });
});
