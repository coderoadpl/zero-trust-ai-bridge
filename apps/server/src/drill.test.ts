import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { backupCreateOutputSchema } from '#core/contract/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';
import { restore } from './restore.js';

const call = (app: ReturnType<typeof buildApp>, path: string, token: string, body?: unknown) => app.request(path, {
  method: 'POST', headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
});
const data = async (response: Response): Promise<unknown> => {
  const answer: unknown = await response.json();
  expect(response.status).toBe(200);
  return z.object({ ok: z.literal(true), data: z.unknown() }).parse(answer).data;
};

it('exports a verified backup checkpoint and proves the restored control without an anchor volume', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-drill-check-'));
  let original: AppDeps | null = null;
  let restored: AppDeps | null = null;
  try {
    const common = { ZTAB_MASTER_KEY: Buffer.alloc(32).toString('base64'), ZTAB_GMAIL_ADAPTER: 'fake', ZTAB_DRIVE_ADAPTER: 'fake' };
    const sourceEnv = serverEnvSchema.parse({ ...common, ZTAB_DB_PATH: join(dir, 'source'), ZTAB_AUDIT_ANCHOR_FILE: join(dir, 'source.anchor'), ZTAB_BACKUP_DIR: join(dir, 'backups') });
    await migrate(sourceEnv);
    original = await compose(sourceEnv);
    let now = Date.now();
    const source = buildApp({ ...original, clock: { nowIso: () => new Date(now).toISOString() }, peerAddress: () => '127.0.0.1' });
    const setupCode = (await readFile(original.ownerSetupCodeFile, 'utf8')).trim();
    const owner = z.object({ ownerToken: z.string() }).parse(await data(await call(source, '/api/owner/init', '', { setupCode }))).ownerToken;
    const device = z.object({ token: z.string() }).parse(await data(await call(source, '/api/credentials', owner, { name: 'drill-device', executionMode: 'approval', grants: [] }))).token;
    const poolId = z.object({ id: z.uuid() }).parse(await data(await call(source, '/api/secret-pools', owner, { name: 'owner' }))).id;
    const controlValue = 'fake-restore-control-0123456789';
    const expected = { sha256: createHash('sha256').update(controlValue).digest('hex') };
    await data(await call(source, '/api/secrets', owner, { poolId, name: 'drill-canary', value: controlValue,
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: [{ host: 'control.invalid', scheme: 'https' }] }));
    const olderBackup = backupCreateOutputSchema.parse(await data(await call(source, '/api/owner/backups', owner)));
    now += 1_000;
    const backup = backupCreateOutputSchema.parse(await data(await call(source, '/api/owner/backups', owner)));
    const pick = { directory: backup.directory };
    const checkpoint = { anchor: backup.manifest.auditHead, createdAt: backup.manifest.createdAt, masterKeyKid: backup.manifest.masterKeyKid };
    expect(await data(await call(source, '/api/owner/backup/checkpoint', owner, pick))).toEqual(checkpoint);
    expect((await call(source, '/api/owner/backup/checkpoint', device, pick)).status).toBe(403);
    expect((await call(source, '/api/owner/backup/checkpoint', owner, { directory: dir })).status).toBe(404);
    const db = join(dir, 'restored');
    const absentAnchor = join(dir, 'no-volume.anchor');
    const result = await restore({ env: { ...common, ZTAB_DB_PATH: db, ZTAB_AUDIT_ANCHOR_FILE: absentAnchor }, argv: ['--from', backup.directory, '--apply'] });
    expect(result.ok).toBe(true);
    await expect(readFile(absentAnchor)).rejects.toMatchObject({ code: 'ENOENT' });
    restored = await compose(serverEnvSchema.parse({ ...common, ZTAB_DB_PATH: db }));
    const drill = buildApp({ ...restored, peerAddress: () => '127.0.0.1' });
    expect(await data(await call(drill, '/api/owner/drill/check', owner, expected))).toEqual({ matched: true });
    expect((await call(drill, '/api/owner/drill/check', device, expected)).status).toBe(403);
    const mismatch = await call(drill, '/api/owner/drill/check', owner, { sha256: '7'.repeat(64) });
    expect(mismatch.status).toBe(409);
    expect((await mismatch.text()).includes(controlValue)).toBe(false);
    expect(await data(await call(drill, '/api/owner/audit/checkpoint/verify', owner, checkpoint))).toEqual(backup.manifest.auditHead);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', device, checkpoint)).status).toBe(403);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', owner, { ...checkpoint, anchor: { ...checkpoint.anchor, hash: 'c'.repeat(64) } })).status).toBe(409);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', owner, { ...checkpoint, anchor: { ...checkpoint.anchor, seq: checkpoint.anchor.seq + 1 } })).status).toBe(409);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', owner, { ...checkpoint, masterKeyKid: 'sha256:1111111111111111' })).status).toBe(409);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', owner, { ...checkpoint, createdAt: '2020-01-01T00:00:00.000Z' })).status).toBe(409);
    expect(olderBackup.manifest.createdAt).not.toBe(checkpoint.createdAt);
    expect((await call(drill, '/api/owner/audit/checkpoint/verify', owner, { ...checkpoint, createdAt: olderBackup.manifest.createdAt })).status).toBe(409);
    const manifest = join(backup.directory, 'manifest.json');
    await writeFile(manifest, JSON.stringify({ ...backup.manifest, manifestMac: 'd'.repeat(64) }));
    expect((await call(source, '/api/owner/backup/checkpoint', owner, pick)).status).toBe(404);
  } finally {
    await restored?.close();
    await original?.close();
    await rm(dir, { recursive: true, force: true });
  }
}, 60_000);
