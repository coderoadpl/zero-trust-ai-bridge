import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { appendFile, chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb } from '#adapters/db/client.js';
import { auditAnchorLine, backupManifestSchema, parseAuditAnchorHistory, type BackupCreateOutput } from '#core/contract/index.js';
import { ok } from '#core/domain/index.js';
import { serverEnvSchema, type LedgerRepositories, type ReleaseAuditFactory, type ServerEnv } from '#core/server/index.js';

import { syncAuditAnchor } from './anchor.js';
import { backupPort, pgliteArchiveHead } from './composition.js';
import { restore, restoreReleaseWarnings, restoreSecretWarnings } from './restore.js';
import { serverLockPath } from './server-lock.js';

const masterKey = Buffer.alloc(32).toString('base64');
const otherMasterKey = Buffer.alloc(32, 9).toString('base64');
const ownerActor = { kind: 'owner', authId: '00000000-0000-4000-8000-000000000057' } as const;
const now = '2026-09-22T08:00:00.000Z';
const sha256Hex = (input: Buffer | string): string => createHash('sha256').update(input).digest('hex');

const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  await chmod(dir, 0o700);
  return dir;
};

const envFor = (dataDir: string, anchorFile: string, key = masterKey): ServerEnv =>
  serverEnvSchema.parse({
    ZTAB_MASTER_KEY: key,
    ZTAB_DB_PATH: dataDir,
    ZTAB_AUDIT_ANCHOR_FILE: anchorFile,
    APP_COMMIT_SHA: 'restore-test',
    ZTAB_DRIVE_ADAPTER: 'fake',
  });

const rawEnvFor = (dataDir: string, anchorFile: string, key = masterKey): NodeJS.ProcessEnv => ({
  ZTAB_MASTER_KEY: key,
  ZTAB_DB_PATH: dataDir,
  ZTAB_AUDIT_ANCHOR_FILE: anchorFile,
  APP_COMMIT_SHA: 'restore-test',
  ZTAB_DRIVE_ADAPTER: 'fake',
  ZTAB_DB_DRIVER: 'pglite',
});

const appendAudit = async (env: ServerEnv, at: string): Promise<void> => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.migrate();
    await db.repositories.auditEvents.append({
      id: randomUUID(),
      at,
      actor: { kind: 'system' },
      action: 'owner.initialised',
      subject: {},
      callKind: null,
      payload: { at },
    });
  } finally {
    await db.close();
  }
};

const createBackup = async (env: ServerEnv, backupDir: string) => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.migrate();
    await db.repositories.auditEvents.append({
      id: randomUUID(),
      at: now,
      actor: { kind: 'system' },
      action: 'owner.initialised',
      subject: {},
      callKind: null,
      payload: { fixture: 'before-backup' },
    });
    await db.repositories.projects.create({
      id: randomUUID(),
      name: 'bound before backup',
      credentialId: randomUUID(),
      connectionId: randomUUID(),
      status: 'submitted',
      note: null,
      createdAt: now,
      submittedAt: now,
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
      expiresAt: null,
      projectHash: null,
      previewedAt: null,
      boundExecutionMode: 'auto',
      boundAllowHighRiskAuto: true,
    });
    const port = backupPort({
      backupDir,
      auditAnchorFile: env.ZTAB_AUDIT_ANCHOR_FILE,
      dbDriver: env.ZTAB_DB_DRIVER,
      db,
      currentMasterKeyKid: () => keyIdForMasterKey(env.ZTAB_MASTER_KEY),
      masterKey: () => env.ZTAB_MASTER_KEY,
      attestation: { version: '0.1.0', sha: 'restore-test' },
      archiveHead: pgliteArchiveHead(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY)),
    });
    const backup = await port.create({ actor: ownerActor, nowIso: '2026-09-22T08:01:00.000Z' });
    expect(backup.ok).toBe(true);
    if (!backup.ok) throw new Error(backup.error.message);
    const rows = await db.repositories.auditEvents.list();
    return { backup: backup.value, rows, projects: await db.repositories.projects.list() };
  } finally {
    await db.close();
  }
};

const negativeRestoreFixture = async () => {
  const root = await tempDir('ztab-restore-negative-');
  const dataDir = join(root, 'data');
  const anchorFile = join(root, 'audit.anchor');
  const raw = rawEnvFor(dataDir, anchorFile);
  const { backup } = await createBackup(envFor(dataDir, anchorFile), join(root, 'backups'));
  return { root, dataDir, anchorFile, raw, backup };
};

const secretPoolId = '00000000-0000-4000-8000-00000000e001';
const echoSecretId = '00000000-0000-4000-8000-00000000e002';
const retiredSecretId = '00000000-0000-4000-8000-00000000e003';
const valueBeforeBackup = 'restore-value-before-backup-0123456789';
const valueAfterBackup = 'restore-value-after-backup-9876543210';

const ownerSecretEvent = (action: 'secret.pool_created' | 'secret.created' | 'secret.rotated' | 'secret.revoked', secretId: string | null) => ({
  id: randomUUID(),
  at: now,
  actor: ownerActor,
  action,
  subject: secretId === null ? {} : { secretId },
  callKind: null,
  payload: {},
});

type SecretCreateRecord = Parameters<LedgerRepositories['secrets']['create']>[0]['secret'];

const secretRecord = (id: string, name: string): SecretCreateRecord => ({
  id,
  poolId: secretPoolId,
  name,
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'echo.smoke.test', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  createdAt: now,
});

const storeSecrets = async (env: ServerEnv): Promise<void> => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.migrate();
    const pool = await db.repositories.secrets.createPool({
      pool: { id: secretPoolId, name: 'smoke', description: '', createdAt: now, updatedAt: now },
      auditEvent: ownerSecretEvent('secret.pool_created', null),
    });
    expect(pool.ok).toBe(true);
    for (const [id, name] of [[echoSecretId, 'echo'], [retiredSecretId, 'retired']] as const) {
      const created = await db.repositories.secrets.create({
        secret: secretRecord(id, name),
        value: { kind: 'token', value: valueBeforeBackup },
        auditEvent: ownerSecretEvent('secret.created', id),
      });
      expect(created.ok).toBe(true);
    }
  } finally {
    await db.close();
  }
};

const rotateAndRevokeAfterBackup = async (env: ServerEnv): Promise<void> => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    const rotated = await db.repositories.secrets.rotate({
      secretId: echoSecretId,
      value: { kind: 'token', value: valueAfterBackup },
      nowIso: '2026-09-22T08:02:00.000Z',
      auditEvent: () => ownerSecretEvent('secret.rotated', echoSecretId),
    });
    expect(rotated).toMatchObject({ ok: true, value: { secret: { currentVersion: 2 } } });
    const revoked = await db.repositories.secrets.revoke({
      secretId: retiredSecretId,
      nowIso: '2026-09-22T08:02:30.000Z',
      auditEvent: () => ownerSecretEvent('secret.revoked', retiredSecretId),
    });
    expect(revoked.ok).toBe(true);
  } finally {
    await db.close();
  }
};

const restoredSecretState = async (env: ServerEnv) => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    return (await db.repositories.secrets.list()).map(({ secret }) => ({ name: secret.name, currentVersion: secret.currentVersion, revokedAt: secret.revokedAt }));
  } finally {
    await db.close();
  }
};

const verifyRows = async (env: ServerEnv) => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.migrate();
    const head = await db.repositories.auditEvents.verifyChain();
    return {
      head,
      rows: await db.repositories.auditEvents.list(),
      projects: await db.repositories.projects.list(),
    };
  } finally {
    await db.close();
  }
};

const writeManifest = async (backup: BackupCreateOutput, manifest: unknown): Promise<void> => {
  await writeFile(join(backup.directory, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
};

describe('offline restore', () => {
  it('round-trips a backup, moves the current data directory aside, and restores backup rows', async () => {
    const root = await tempDir('ztab-restore-roundtrip-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const backupDir = join(root, 'backups');
    const env = envFor(dataDir, anchorFile);
    const { backup, rows, projects } = await createBackup(env, backupDir);
    await appendAudit(env, '2026-09-22T08:02:00.000Z');

    const result = await restore({
      env: rawEnvFor(dataDir, anchorFile),
      argv: ['--from', backup.directory, '--apply'],
    });

    expect(result).toMatchObject({ ok: true, value: { applied: true, forced: false, restoredHead: backup.manifest.auditHead } });
    expect(result.ok && result.value?.preRestoreDir?.startsWith(`${dataDir}.pre-restore-`)).toBe(true);
    if (!result.ok || result.value === null || result.value.preRestoreDir === null) throw new Error('expected applied restore');
    expect(existsSync(result.value.preRestoreDir)).toBe(true);
    expect(statSync(dataDir).mode & 0o777).toBe(0o700);
    const restored = await verifyRows(env);
    expect(restored.head).toEqual({ ok: true, value: backup.manifest.auditHead });
    expect(restored.rows).toEqual(rows);
    expect(restored.projects).toEqual(projects);
    expect(restored.projects).toEqual([expect.objectContaining({ boundExecutionMode: 'auto', boundAllowHighRiskAuto: true })]);
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('rejects archive tampering even when the manifest hash is recomputed', async () => {
    const root = await tempDir('ztab-restore-tampered-archive-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));
    await appendAudit(env, '2026-09-22T08:02:00.000Z');
    const before = await verifyRows(env);
    const archivePath = join(backup.directory, backup.manifest.archiveFile);
    const archive = await readFile(archivePath);
    const tampered = Buffer.from(archive);
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    await writeFile(archivePath, tampered, { mode: 0o600 });
    const manifest = backupManifestSchema.parse({
      ...backup.manifest,
      archiveSha256: sha256Hex(tampered),
      archiveBytes: tampered.byteLength,
    });
    await writeManifest(backup, manifest);

    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Backup manifest signature is invalid' },
    });
    await expect(verifyRows(env)).resolves.toEqual(before);
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('rejects manifest field edits and unsigned v1 manifests by default', async () => {
    const root = await tempDir('ztab-restore-tampered-manifest-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));
    const edited = backupManifestSchema.parse({ ...backup.manifest, archiveBytes: backup.manifest.archiveBytes + 1 });
    await writeManifest(backup, edited);

    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Backup manifest signature is invalid' },
    });

    if (backup.manifest.format !== 'ztab-backup/2') throw new Error('expected signed backup');
    const unsignedManifest = {
      createdAt: backup.manifest.createdAt,
      appVersion: backup.manifest.appVersion,
      commit: backup.manifest.commit,
      dbDriver: backup.manifest.dbDriver,
      archiveFile: backup.manifest.archiveFile,
      archiveSha256: backup.manifest.archiveSha256,
      archiveBytes: backup.manifest.archiveBytes,
      auditHead: backup.manifest.auditHead,
      migrationsHead: backup.manifest.migrationsHead,
      masterKeyKid: backup.manifest.masterKeyKid,
      anchorFile: backup.manifest.anchorFile,
      anchorSha256: backup.manifest.anchorSha256,
    };
    const unsigned = {
      ...unsignedManifest,
      format: 'ztab-backup/1',
    };
    await writeManifest(backup, unsigned);
    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Backup manifest signature is invalid' },
    });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('accepts an explicitly allowed unsigned backup and records the restore', async () => {
    const root = await tempDir('ztab-restore-unsigned-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));
    if (backup.manifest.format !== 'ztab-backup/2') throw new Error('expected signed backup');
    const { manifestMac: _manifestMac, ...unsigned } = backup.manifest;
    expect(_manifestMac).toMatch(/^[a-f0-9]{64}$/u);
    await writeManifest(backup, { ...unsigned, format: 'ztab-backup/1' });

    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--allow-unsigned'] })).resolves.toMatchObject({
      ok: true,
      value: { allowedUnsigned: true, applied: false, restoredHead: backup.manifest.auditHead },
    });
    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--allow-unsigned', '--apply'] })).resolves.toMatchObject({
      ok: true,
      value: { allowedUnsigned: true, applied: true, restoredHead: backup.manifest.auditHead },
    });
    const lines = (await readFile(anchorFile, 'utf8')).trim().split('\n');
    expect(lines.at(-2)).toContain('"kind":"restore"');
    expect(lines.at(-2)).toContain('"unsignedManifest":true');
    expect(lines.at(-1)).toBe(auditAnchorLine(backup.manifest.auditHead).trim());
    await expect(verifyRows(env)).resolves.toMatchObject({ head: { ok: true, value: backup.manifest.auditHead } });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('restores into a missing data directory, the disaster case backups exist for', async () => {
    const root = await tempDir('ztab-restore-missing-');
    const dataDir = join(root, 'nested', 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    await mkdir(join(root, 'nested'), { mode: 0o700 });
    const { backup, rows } = await createBackup(env, join(root, 'backups'));
    await appendFile(anchorFile, auditAnchorLine(backup.manifest.auditHead), { mode: 0o600 });
    await rm(join(root, 'nested'), { recursive: true, force: true });

    const result = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] });

    expect(result).toMatchObject({ ok: true, value: { applied: true, forced: false, restoredHead: backup.manifest.auditHead, preRestoreDir: null } });
    expect(statSync(dataDir).mode & 0o777).toBe(0o700);
    const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
    try {
      const head = await db.repositories.auditEvents.verifyChain();
      expect(head).toEqual({ ok: true, value: backup.manifest.auditHead });
      if (!head.ok) throw new Error(head.error.message);
      await expect(db.repositories.auditEvents.list()).resolves.toEqual(rows);
      await expect(syncAuditAnchor({ auditEvents: db.repositories.auditEvents, auditHead: head.value }, anchorFile)).resolves.toBeUndefined();
    } finally {
      await db.close();
      await rm(root, { recursive: true, force: true });
    }
  }, 20_000);

  it('drops the archived server lock and owner setup code from the restored data directory', async () => {
    const root = await tempDir('ztab-restore-host-local-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    await mkdir(dataDir, { recursive: true, mode: 0o700 });
    await writeFile(serverLockPath(dataDir), `${String(process.pid)}\n`, { mode: 0o600 });
    await writeFile(join(dataDir, 'owner-setup-code'), 'setup-code-fixture\n', { mode: 0o600 });
    const { backup } = await createBackup(env, join(root, 'backups'));
    await rm(serverLockPath(dataDir), { force: true });

    const result = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] });

    expect(result).toMatchObject({ ok: true, value: { applied: true } });
    expect(existsSync(serverLockPath(dataDir))).toBe(false);
    expect(existsSync(join(dataDir, 'owner-setup-code'))).toBe(false);
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('anchors the archived head when audit events land while the backup is taken', async () => {
    const root = await tempDir('ztab-restore-concurrent-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const encryptor = createAesGcmEncryptor(env.ZTAB_MASTER_KEY);
    const db = await createDb(env, encryptor, sha256Hasher);
    const concurrentAppend = (fixture: string) =>
      db.repositories.auditEvents.append({
        id: randomUUID(),
        at: now,
        actor: { kind: 'system' },
        action: 'owner.initialised',
        subject: {},
        callKind: null,
        payload: { fixture },
      });
    let backup: BackupCreateOutput;
    try {
      await db.migrate();
      const dump = db.dumpDataDirGzip;
      if (dump === undefined) throw new Error('expected PGlite dump support');
      const port = backupPort({
        backupDir: join(root, 'backups'),
        auditAnchorFile: anchorFile,
        dbDriver: env.ZTAB_DB_DRIVER,
        db: {
          ...db,
          dumpDataDirGzip: async () => {
            await concurrentAppend('between-audit-and-dump');
            const archive = await dump();
            await concurrentAppend('after-dump');
            return archive;
          },
        },
        currentMasterKeyKid: () => keyIdForMasterKey(env.ZTAB_MASTER_KEY),
        masterKey: () => env.ZTAB_MASTER_KEY,
        attestation: { version: '0.1.0', sha: 'restore-test' },
        archiveHead: pgliteArchiveHead(env, encryptor),
      });
      const created = await port.create({ actor: ownerActor, nowIso: now });
      if (!created.ok) throw new Error(created.error.message);
      backup = created.value;
      await concurrentAppend('after-backup');
      const live = await db.repositories.auditEvents.verifyChain();
      expect(live.ok && live.value.seq).toBe(4);
    } finally {
      await db.close();
    }

    expect(backup.manifest.auditHead.seq).toBe(2);
    expect(parseAuditAnchorHistory(await readFile(anchorFile, 'utf8')).last).toEqual(backup.manifest.auditHead);
    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: true,
      value: { applied: false, forced: false, restoredHead: backup.manifest.auditHead },
    });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses a live server lock before reading the backup', async () => {
    const root = await tempDir('ztab-restore-lock-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    await mkdir(dataDir, { mode: 0o700 });
    await writeFile(serverLockPath(dataDir), `${String(process.pid + 1)}\n`, { mode: 0o600 });
    const kill = vi.spyOn(process, 'kill').mockImplementation((pid) => {
      if (pid === process.pid + 1) return true;
      throw new Error('unexpected pid');
    });
    try {
      await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', root] })).resolves.toMatchObject({
        ok: false,
        error: { code: 'conflict' },
      });
    } finally {
      kill.mockRestore();
      await rm(root, { recursive: true, force: true });
    }
  });

  it('validates arguments and environment before opening a backup', async () => {
    const root = await tempDir('ztab-restore-validation-');
    const raw = rawEnvFor(join(root, 'data'), join(root, 'audit.anchor'));
    await expect(restore({ env: raw, argv: [] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(restore({ env: raw, argv: ['--from'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(restore({ env: raw, argv: ['--bogus'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(restore({ env: { ...raw, ZTAB_MASTER_KEY: 'not-base64' }, argv: ['--from', root] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(
      restore({ env: { ...raw, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: 'postgres://localhost/ztab' }, argv: ['--from', root] }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    const withoutAnchor = { ...raw };
    delete withoutAnchor.ZTAB_AUDIT_ANCHOR_FILE;
    await expect(restore({ env: withoutAnchor, argv: ['--from', root] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await rm(root, { recursive: true, force: true });
  });

  it('refuses a tampered archive and a wrong master key', async () => {
    const root = await tempDir('ztab-restore-refuse-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));

    await appendFile(join(backup.directory, backup.manifest.archiveFile), 'tamper');
    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    const clean = await createBackup(env, join(root, 'backups-clean'));
    const wrongKey = await restore({ env: rawEnvFor(dataDir, anchorFile, otherMasterKey), argv: ['--from', clean.backup.directory] });
    expect(wrongKey.ok).toBe(false);
    if (wrongKey.ok) throw new Error('expected key mismatch');
    expect(wrongKey.error).toMatchObject({ code: 'validation' });
    expect(wrongKey.error.message).toMatch(/master key id/u);
    await writeFile(
      join(clean.backup.directory, 'manifest.json'),
      `${JSON.stringify({ ...clean.backup.manifest, masterKeyKid: keyIdForMasterKey(otherMasterKey) })}\n`,
      { mode: 0o600 },
    );
    await expect(restore({ env: rawEnvFor(dataDir, anchorFile, otherMasterKey), argv: ['--from', clean.backup.directory] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Backup manifest signature is invalid' },
    });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses malformed backups', async () => {
    const root = await tempDir('ztab-restore-negative-');
    const raw = rawEnvFor(join(root, 'data'), join(root, 'audit.anchor'));
    const invalidBackup = join(root, 'invalid-backup');
    await mkdir(invalidBackup, { mode: 0o700 });
    await writeFile(join(invalidBackup, 'manifest.json'), '{}', { mode: 0o600 });
    await expect(restore({ env: raw, argv: ['--from', invalidBackup] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses unreadable archives', async () => {
    const { root, raw, backup } = await negativeRestoreFixture();
    const missingArchive = join(root, 'missing-archive');
    await mkdir(missingArchive, { mode: 0o700 });
    await writeFile(
      join(missingArchive, 'manifest.json'),
      `${JSON.stringify({ ...backup.manifest, archiveFile: 'missing.tar.gz' })}\n`,
      { mode: 0o600 },
    );
    await expect(restore({ env: raw, argv: ['--from', missingArchive] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    const invalidArchive = join(root, 'invalid-archive');
    const invalidArchiveBytes = 'not a pglite archive';
    await mkdir(invalidArchive, { mode: 0o700 });
    await writeFile(
      join(invalidArchive, 'manifest.json'),
      `${JSON.stringify({ ...backup.manifest, archiveSha256: sha256Hex(invalidArchiveBytes), archiveBytes: invalidArchiveBytes.length })}\n`,
      { mode: 0o600 },
    );
    await writeFile(join(invalidArchive, backup.manifest.archiveFile), invalidArchiveBytes, { mode: 0o600 });
    await expect(restore({ env: raw, argv: ['--from', invalidArchive] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses mismatched backup heads', async () => {
    const { root, raw, backup } = await negativeRestoreFixture();
    const previousEnv = process.env;
    const previousArgv = process.argv;
    try {
      process.env = { ...raw };
      process.argv = ['node', 'restore', '--', '--from', backup.directory];
      await expect(restore()).resolves.toMatchObject({
        ok: true,
        value: { applied: false, forced: false, restoredHead: backup.manifest.auditHead },
      });
    } finally {
      process.env = previousEnv;
      process.argv = previousArgv;
    }

    const mismatchedHead = join(root, 'mismatched-head');
    await mkdir(mismatchedHead, { mode: 0o700 });
    await writeFile(join(mismatchedHead, 'manifest.json'), `${JSON.stringify({ ...backup.manifest, auditHead: { seq: 1, hash: 'wrong' } })}\n`, {
      mode: 0o600,
    });
    await writeFile(join(mismatchedHead, backup.manifest.archiveFile), await readFile(join(backup.directory, backup.manifest.archiveFile)), {
      mode: 0o600,
    });
    await expect(restore({ env: raw, argv: ['--from', mismatchedHead] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses contradicted anchors and an occupied pre-restore directory', async () => {
    const { root, dataDir, anchorFile, raw, backup } = await negativeRestoreFixture();
    await writeFile(anchorFile, auditAnchorLine({ seq: 0, hash: 'genesis' }), { mode: 0o600 });
    await expect(restore({ env: raw, argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: true,
      value: { applied: false, forced: false, restoredHead: backup.manifest.auditHead },
    });

    await writeFile(anchorFile, auditAnchorLine({ seq: 1, hash: 'wrong' }), { mode: 0o600 });
    await expect(restore({ env: raw, argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });

    await writeFile(anchorFile, `${auditAnchorLine({ seq: 0, hash: 'genesis' })}{"seq":\n`, { mode: 0o600 });
    const torn = await restore({ env: raw, argv: ['--from', backup.directory] });
    expect(torn).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(torn.ok ? '' : torn.error.message).toMatch(/^audit anchor line 2 is neither an anchor nor a restore marker/u);

    await writeFile(anchorFile, auditAnchorLine(backup.manifest.auditHead), { mode: 0o600 });
    const occupiedPreRestore = `${dataDir}.pre-restore-2026-09-22T08:09:00.000Z`;
    await mkdir(occupiedPreRestore, { mode: 0o700 });
    await writeFile(join(occupiedPreRestore, 'keep'), 'occupied\n', { mode: 0o600 });
    await expect(
      restore({ env: raw, argv: ['--from', backup.directory, '--apply'], nowIso: () => '2026-09-22T08:09:00.000Z' }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', message: 'Restore apply failed' },
    });
    expect(existsSync(dataDir)).toBe(true);

    await rm(anchorFile, { force: true });
    await expect(restore({ env: raw, argv: ['--from', backup.directory] })).resolves.toMatchObject({
      ok: true,
      value: { applied: false, forced: false, restoredHead: backup.manifest.auditHead },
    });
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('keeps a forced rollback visible by failing when the marker cannot be written', async () => {
    const root = await tempDir('ztab-restore-marker-fail-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));
    await appendAudit(env, '2026-09-22T08:06:00.000Z');
    const current = await verifyRows(env);
    expect(current.head.ok).toBe(true);
    if (!current.head.ok) throw new Error(current.head.error.message);
    await writeFile(anchorFile, auditAnchorLine(current.head.value), { mode: 0o600 });
    await chmod(anchorFile, 0o400);

    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply', '--force'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', message: 'Could not append audit restore marker' },
    });
    await expect(verifyRows(env)).resolves.toMatchObject({ head: { ok: true, value: current.head.value } });
    expect(existsSync(`${dataDir}.pre-restore-`)).toBe(false);
    await chmod(anchorFile, 0o600).catch(() => undefined);
    await rm(root, { recursive: true, force: true });
  }, 20_000);

  it('refuses rollback past anchored history unless forced, then records a marker that boot accepts', async () => {
    const root = await tempDir('ztab-restore-force-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup } = await createBackup(env, join(root, 'backups'));
    await appendAudit(env, '2026-09-22T08:04:00.000Z');
    const current = await verifyRows(env);
    expect(current.head.ok).toBe(true);
    if (!current.head.ok) throw new Error(current.head.error.message);
    await appendFile(anchorFile, auditAnchorLine(current.head.value), { mode: 0o600 });

    await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const forced = await restore({
      env: rawEnvFor(dataDir, anchorFile),
      argv: ['--from', backup.directory, '--apply', '--force'],
      nowIso: () => '2026-09-22T08:05:00.000Z',
    });
    expect(forced).toMatchObject({ ok: true, value: { applied: true, forced: true } });
    const history = parseAuditAnchorHistory(await readFile(anchorFile, 'utf8'));
    expect(history.hasRestoreMarker).toBe(true);
    expect(history.last).toEqual(backup.manifest.auditHead);

    const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
    try {
      const head = await db.repositories.auditEvents.verifyChain();
      expect(head).toEqual({ ok: true, value: backup.manifest.auditHead });
      if (!head.ok) throw new Error(head.error.message);
      await expect(syncAuditAnchor({ auditEvents: db.repositories.auditEvents, auditHead: head.value }, anchorFile)).resolves.toBeUndefined();
    } finally {
      await db.close();
      await rm(root, { recursive: true, force: true });
    }
  }, 20_000);

  it('verifies only anchors after the last forced restore, so later backups restore without --force', async () => {
    const root = await tempDir('ztab-restore-after-force-');
    const dataDir = join(root, 'data');
    const anchorFile = join(root, 'audit.anchor');
    const env = envFor(dataDir, anchorFile);
    const { backup: older } = await createBackup(env, join(root, 'backups'));
    await appendAudit(env, '2026-09-22T08:04:00.000Z');
    await appendAudit(env, '2026-09-22T08:04:30.000Z');
    const abandoned = await verifyRows(env);
    if (!abandoned.head.ok) throw new Error(abandoned.head.error.message);
    await appendFile(anchorFile, auditAnchorLine(abandoned.head.value), { mode: 0o600 });

    await expect(
      restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', older.directory, '--apply', '--force'], nowIso: () => '2026-09-22T08:05:00.000Z' }),
    ).resolves.toMatchObject({ ok: true, value: { applied: true, forced: true } });

    await appendAudit(env, '2026-09-22T08:06:00.000Z');
    const { backup: newer } = await createBackup(env, join(root, 'backups-newer'));
    expect(newer.manifest.auditHead.seq).toBeGreaterThan(abandoned.head.value.seq);
    await appendAudit(env, '2026-09-22T08:07:00.000Z');

    await expect(
      restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', newer.directory, '--apply'], nowIso: () => '2026-09-22T08:08:00.000Z' }),
    ).resolves.toMatchObject({ ok: true, value: { applied: true, forced: false, restoredHead: newer.manifest.auditHead } });
    await expect(verifyRows(env)).resolves.toMatchObject({ head: { ok: true, value: newer.manifest.auditHead } });
    await rm(root, { recursive: true, force: true });
  }, 30_000);
  describe('secret resurrection warning', () => {
    const expectedSecrets = [
      { pool: 'smoke', name: 'echo', currentVersion: 1, revoked: false },
      { pool: 'smoke', name: 'retired', currentVersion: 1, revoked: false },
    ];
    const warningsFor = (backupCreatedAt: string, verb: 'are' | 'would be') => [
      'warning: restored secrets (current version): smoke/echo v1, smoke/retired v1',
      `warning: secrets rotated or revoked after ${backupCreatedAt} ${verb} live again in this database: revoke them at the provider or run \`ztab secret revoke\``,
    ];

    const backupBeforeRotation = async (prefix: string) => {
      const root = await tempDir(prefix);
      const dataDir = join(root, 'data');
      const anchorFile = join(root, 'audit.anchor');
      const env = envFor(dataDir, anchorFile);
      await storeSecrets(env);
      const { backup } = await createBackup(env, join(root, 'backups'));
      await rotateAndRevokeAfterBackup(env);
      return { root, dataDir, anchorFile, env, backup };
    };

    it('lists the restored secrets and warns on a restore that needs no --force, verified or applied', async () => {
      const { root, dataDir, anchorFile, env, backup } = await backupBeforeRotation('ztab-restore-secrets-');
      try {
        const verified = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] });
        expect(verified).toMatchObject({ ok: true, value: { applied: false, forced: false, backupCreatedAt: backup.manifest.createdAt, restoredSecrets: expectedSecrets } });
        if (!verified.ok || verified.value === null) throw new Error('expected verified restore');
        expect(restoreSecretWarnings(verified.value)).toEqual(warningsFor(backup.manifest.createdAt, 'would be'));

        const applied = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] });
        expect(applied).toMatchObject({ ok: true, value: { applied: true, forced: false, restoredSecrets: expectedSecrets } });
        if (!applied.ok || applied.value === null) throw new Error('expected applied restore');
        expect(restoreSecretWarnings(applied.value)).toEqual(warningsFor(backup.manifest.createdAt, 'are'));
        expect(JSON.stringify(applied.value)).not.toContain(valueBeforeBackup);
        expect(JSON.stringify(restoreSecretWarnings(applied.value))).not.toContain(valueBeforeBackup);
        await expect(restoredSecretState(env)).resolves.toEqual([
          { name: 'echo', currentVersion: 1, revokedAt: null },
          { name: 'retired', currentVersion: 1, revokedAt: null },
        ]);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    }, 30_000);

    it('lists the restored secrets and warns on a forced restore past anchored history', async () => {
      const { root, dataDir, anchorFile, env, backup } = await backupBeforeRotation('ztab-restore-secrets-forced-');
      try {
        const current = await verifyRows(env);
        if (!current.head.ok) throw new Error(current.head.error.message);
        await appendFile(anchorFile, auditAnchorLine(current.head.value), { mode: 0o600 });
        await expect(restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] })).resolves.toMatchObject({
          ok: false,
          error: { code: 'conflict' },
        });

        const forced = await restore({
          env: rawEnvFor(dataDir, anchorFile),
          argv: ['--from', backup.directory, '--apply', '--force'],
          nowIso: () => '2026-09-22T08:05:00.000Z',
        });
        expect(forced).toMatchObject({ ok: true, value: { applied: true, forced: true, restoredSecrets: expectedSecrets } });
        if (!forced.ok || forced.value === null) throw new Error('expected forced restore');
        expect(restoreSecretWarnings(forced.value)).toEqual(warningsFor(backup.manifest.createdAt, 'are'));
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    }, 30_000);

    it('still warns when the backup holds no secret and marks revoked secrets', () => {
      expect(restoreSecretWarnings({ applied: true, backupCreatedAt: now, restoredSecrets: [] })[0]).toBe('warning: restored secrets (current version): none');
      expect(
        restoreSecretWarnings({
          applied: true,
          backupCreatedAt: now,
          restoredSecrets: [{ pool: 'smoke', name: 'gone', currentVersion: 3, revoked: true }],
        }),
      ).toEqual([
        'warning: restored secrets (current version): smoke/gone v3 (revoked)',
        `warning: secrets rotated or revoked after ${now} are live again in this database: revoke them at the provider or run \`ztab secret revoke\``,
      ]);
    });
  });

  describe('release profile and grant listing', () => {
    const profileId = '00000000-0000-4000-8000-00000000e301';
    const deviceIds = ['00000000-0000-4000-8000-00000000e401', '00000000-0000-4000-8000-00000000e402'] as const;
    const releaseAudit: ReleaseAuditFactory = (event) => ({ id: randomUUID(), at: now, actor: ownerActor, callKind: null, ...event });

    const grantBeforeBackup = async (env: ServerEnv): Promise<void> => {
      const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
      try {
        await db.migrate();
        expect(
          await db.repositories.releases.setReleaseMode({
            secretId: echoSecretId,
            releaseMode: 'lease',
            updatedAt: now,
            auditEvent: (facts) => ({ id: randomUUID(), at: now, actor: ownerActor, action: 'secret.release_mode_changed', subject: { secretId: echoSecretId }, callKind: null, payload: { ...facts } }),
            audit: releaseAudit,
          }),
        ).toMatchObject({ ok: true });
        const profile = {
          id: profileId,
          name: 'kube-test-1',
          description: '',
          secretId: echoSecretId,
          target: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
          command: null,
          argvAcknowledged: false,
          configVersion: 1,
          createdAt: now,
          updatedAt: now,
          deletedAt: null,
        } as const;
        expect(await db.repositories.releases.createProfile({ secretId: echoSecretId, build: () => ok(profile), audit: releaseAudit })).toMatchObject({ ok: true });
        for (const [index, name] of ['node-build', 'node-exec'].entries()) {
          const id = deviceIds[index] ?? '';
          await db.repositories.credentials.create({
            id,
            name,
            connectionId: null,
            secretHash: 'hash',
            executionMode: 'approval',
            grants: [],
            expiresAt: null,
            rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
            allowHighRiskAuto: false,
            revokedAt: null,
            createdAt: now,
            lastUsedAt: now,
          });
          const grant = index === 0 ? { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 500 } as const : { mode: 'approval', leaseSeconds: null, releasesPerDay: 500 } as const;
          expect(await db.repositories.releases.putGrant({ profileId, credentialId: id, nowIso: now, grant, audit: releaseAudit })).toMatchObject({ ok: true });
        }
      } finally {
        await db.close();
      }
    };

    const removeGrantsAfterBackup = async (env: ServerEnv): Promise<void> => {
      const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
      try {
        for (const credentialId of deviceIds) {
          expect(await db.repositories.releases.removeGrant({ profileId, credentialId, nowIso: '2026-09-22T08:02:00.000Z', audit: releaseAudit })).toMatchObject({ ok: true });
        }
        expect((await db.repositories.releases.listProfiles())[0]?.grants).toEqual([]);
      } finally {
        await db.close();
      }
    };

    it('lists the profiles and grants a restore brings back, also grants removed after the backup', async () => {
      const root = await tempDir('ztab-restore-releases-');
      const dataDir = join(root, 'data');
      const anchorFile = join(root, 'audit.anchor');
      const env = envFor(dataDir, anchorFile);
      try {
        await storeSecrets(env);
        await grantBeforeBackup(env);
        const { backup } = await createBackup(env, join(root, 'backups'));
        await removeGrantsAfterBackup(env);

        const expectedProfiles = [
          {
            name: 'kube-test-1',
            secret: 'smoke/echo',
            grants: [
              { credential: 'node-build', mode: 'lease', leaseUntil: null },
              { credential: 'node-exec', mode: 'approval', leaseUntil: null },
            ],
          },
        ];
        const verified = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory] });
        expect(verified).toMatchObject({ ok: true, value: { applied: false, restoredReleaseProfiles: expectedProfiles } });
        if (!verified.ok || verified.value === null) throw new Error('expected verified restore');
        expect(restoreReleaseWarnings(verified.value)).toEqual([
          'warning: restored release profiles and grants: kube-test-1 (smoke/echo): node-build lease, node-exec approval',
          `warning: release grants removed, leases ended and profiles deleted after ${backup.manifest.createdAt} would be live again in this database: check them with \`ztab release profile list\`, then run \`ztab release ungrant\` or \`ztab release lease end\``,
        ]);

        const applied = await restore({ env: rawEnvFor(dataDir, anchorFile), argv: ['--from', backup.directory, '--apply'] });
        expect(applied).toMatchObject({ ok: true, value: { applied: true, restoredReleaseProfiles: expectedProfiles } });
        if (!applied.ok || applied.value === null) throw new Error('expected applied restore');
        expect(restoreReleaseWarnings(applied.value)[1]).toContain('are live again in this database');
        expect(JSON.stringify(applied.value)).not.toContain(valueBeforeBackup);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    }, 60_000);

    it('says none for a backup without profiles and names a lease end and a profile without grants', () => {
      expect(restoreReleaseWarnings({ applied: true, backupCreatedAt: now, restoredReleaseProfiles: [] })[0]).toBe('warning: restored release profiles and grants: none');
      expect(
        restoreReleaseWarnings({
          applied: true,
          backupCreatedAt: now,
          restoredReleaseProfiles: [
            { name: 'gh-fleet', secret: 'fleet-test/github-agent', grants: [] },
            { name: 'kube-test-1', secret: 'fleet-test/kube-agent', grants: [{ credential: 'node-exec', mode: 'lease', leaseUntil: '2026-09-22T09:00:00.000Z' }] },
          ],
        })[0],
      ).toBe(
        'warning: restored release profiles and grants: gh-fleet (fleet-test/github-agent): no grants; kube-test-1 (fleet-test/kube-agent): node-exec lease (lease until 2026-09-22T09:00:00.000Z)',
      );
    });
  });
});

it('skips the restore entry on an accessible and completely empty drill volume without touching data', async () => {
  const root = await tempDir('ztab-empty-drill-');
  const mount = join(root, 'restore');
  const db = join(root, 'db');
  const anchor = join(root, 'audit.anchor');
  await mkdir(mount);
  const result = spawnSync(process.execPath, ['--import', 'tsx', fileURLToPath(new URL('./restore.ts', import.meta.url)),
    '--from', join(mount, 'data', 'backups', 'selected'), '--apply', '--allow-empty-root', mount], {
    env: rawEnvFor(db, anchor), encoding: 'utf8',
  });
  expect(result).toMatchObject({ status: 0, stdout: 'Restore skipped: empty backup volume\n', stderr: '' });
  expect(existsSync(db)).toBe(false);
  expect(existsSync(anchor)).toBe(false);
});

it.each(['nonempty', 'missing', 'file', 'outside', 'dry-run', 'missing-argument'] as const)('fails rather than skipping a %s source', async (mode) => {
  const root = await tempDir('ztab-drill-failure-');
  const mount = join(root, 'restore');
  if (mode === 'file') await writeFile(mount, 'invalid volume');
  else if (mode !== 'missing') await mkdir(mount);
  if (mode === 'nonempty') await writeFile(join(mount, 'partial-fetch'), 'invalid archive');
  const expectedError = {
    nonempty: 'Backup manifest is invalid', missing: 'Could not read the backup volume',
    file: 'Could not read the backup volume', outside: 'Backup directory must be inside the backup volume',
    'dry-run': '--allow-empty-root requires --apply', 'missing-argument': '--allow-empty-root requires a volume directory',
  };
  const result = await restore({
    env: rawEnvFor(join(root, 'db'), join(root, 'anchor')),
    argv: mode === 'missing-argument' ? ['--allow-empty-root'] : [
      '--allow-empty-root', mount, '--from', mode === 'outside' ? join(root, 'outside') : join(mount, 'selected'),
      ...mode === 'dry-run' ? [] : ['--apply'],
    ],
  });
  expect(result).toMatchObject({ ok: false, error: { code: 'validation', message: expectedError[mode] } });
  expect(existsSync(join(root, 'db'))).toBe(false);
});
