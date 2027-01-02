import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';

import { sql } from 'drizzle-orm';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb } from '#adapters/db/client.js';
import { FakeGmailProvider } from '#adapters/google/fake/gmail.js';
import { FakeDriveProvider } from '#adapters/google/fake/drive.js';
import { GmailApiPort } from '#adapters/google/gmail-api.js';
import { DriveApiPort } from '#adapters/google/drive-api.js';
import { err, internal, ok, type SecretsOperationMeta } from '#core/domain/index.js';
import type {
  AuditAppendInput,
  AuditEventPlaintext,
  AuditVerifyHead,
  LedgerRepositories,
  SecretMetadataPort,
  SecretsOperationDescriptor,
} from '#core/server/index.js';
import * as server from '#core/server/index.js';
import { providerContextFor, secretsCustodyHandlers, serverEnvSchema, unmeteredQuota } from '#core/server/index.js';

import { migrate } from '#adapters/db/migrate.js';

import { buildApp } from './app.js';
import { backupPort, compose, tlsEnvironmentFlags, type ArchiveHeadReader } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const ownerActor = { kind: 'owner', authId: '00000000-0000-4000-8000-000000000101' } as const;
const withFakeDrive = { ZTAB_DRIVE_ADAPTER: 'fake' } as const;
const genesisHash = '0000000000000000000000000000000000000000000000000000000000000000';

type BackupDbInput = Parameters<typeof backupPort>[0]['db'];

const sha256Hex = (input: Buffer) => createHash('sha256').update(input).digest('hex');

const auditRow = (event: AuditAppendInput, seq: number): AuditEventPlaintext => ({
  ...event,
  seq,
  payloadHash: `payload-${String(seq)}`,
  prevHash: seq === 1 ? genesisHash : `head-${String(seq - 1)}`,
  hash: `head-${String(seq)}`,
});

const fakeBackupDb = (input: { dump?: (() => Promise<Blob | File>) | null } = {}): BackupDbInput => {
  const rows: AuditEventPlaintext[] = [];
  const auditEvents: LedgerRepositories['auditEvents'] = {
    append: (event) => {
      const row = auditRow(event, rows.length + 1);
      rows.push(row);
      return Promise.resolve(row);
    },
    findById: (id) => Promise.resolve(rows.find((row) => row.id === id) ?? null),
    findBySeq: (seq) => Promise.resolve(rows.find((row) => row.seq === seq) ?? null),
    list: () => Promise.resolve(rows),
    verifyChain: () => {
      const last = rows.at(-1);
      const head: AuditVerifyHead = last === undefined ? { seq: 0, hash: genesisHash } : { seq: last.seq, hash: last.hash };
      return Promise.resolve(ok(head));
    },
  };
  const db = {
    migrationsHead: () => Promise.resolve('migration-head'),
    repositories: { auditEvents },
  } satisfies BackupDbInput;
  if (input.dump === null) return db;
  return {
    ...db,
    dumpDataDirGzip: input.dump ?? (() => Promise.resolve(new Blob([Buffer.from('archive')]))),
  };
};

const backupFixture = (root: string, overrides: Partial<Parameters<typeof backupPort>[0]> = {}) => {
  const db = overrides.db ?? fakeBackupDb();
  return backupPort({
    backupDir: join(root, 'backups'),
    auditAnchorFile: join(root, 'audit.anchor'),
    dbDriver: 'pglite',
    db,
    currentMasterKeyKid: () => 'master-key-kid',
    masterKey: () => masterKey,
    attestation: { version: '0.1.0', sha: 'compose-test' },
    archiveHead: () => db.repositories.auditEvents.verifyChain(),
    ...overrides,
  });
};

describe('compose', () => {
  it('checks the module code root when started from another working directory', async () => {
    const codeRoot = process.cwd();
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-code-root-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(env);
    process.chdir(tmpdir());
    try {
      const deps = await compose(env);
      try {
        expect(resolve(deps.codeRoot)).toBe(codeRoot);
        const packageJson = z.object({ name: z.literal('zero-trust-ai-bridge') }).parse(JSON.parse(await readFile(join(deps.codeRoot, 'package.json'), 'utf8')));
        expect(packageJson.name).toBe('zero-trust-ai-bridge');
      } finally {
        await deps.close();
      }
    } finally {
      process.chdir(codeRoot);
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('logs the executor failure code and project id without the failure message', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-executor-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    const projectId = '00000000-0000-4000-8000-000000000999';
    const marker = 'planted-executor-failure-detail';
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-09-22T08:00:00.000Z') });
    try {
      await migrate(env);
      const deps = await compose(env);
      const execute = vi.spyOn(server, 'executeProject').mockResolvedValueOnce(err(internal(marker)));
      const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
      try {
        await deps.executorQueue.enqueueProject(projectId);
        const lines = stderr.mock.calls.map(([line]) => String(line));
        expect(lines.join('')).not.toContain(marker);
        expect(lines.map((line): unknown => JSON.parse(line))).toEqual([
          { level: 'error', event: 'executor.failed', projectId, code: 'internal' },
        ]);
      } finally {
        stderr.mockRestore();
        execute.mockRestore();
        await deps.close();
      }
    } finally {
      vi.useRealTimers();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('wires the embedded database into a live health port', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive });
    await migrate(env);
    const deps = await compose(env);
    try {
      expect(deps.scheduledBackup).toBeUndefined();
      expect(deps.attestation.sha).toBe('abc');
      expect(deps.attestation.version).toBe('0.1.0');
      expect(deps.auditHead).toEqual({
        seq: 0,
        hash: '0000000000000000000000000000000000000000000000000000000000000000',
      });
      expect(deps.ownerAuthStatus).toBe('not_initialised');
      await expect(readFile(join(dataDir, 'owner-setup-code'), 'utf8')).resolves.toMatch(/^ztabs_/u);
      expect(deps.ids.nextId()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
      expect(deps.clock.nowIso()).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u);
      expect(deps.hasher.sha256Hex('abc')).toBe(
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      const modifyMeta = deps.registry.get('gmail.messages.modify')?.meta;
      expect(modifyMeta?.readOnly).toBe(false);
      if (modifyMeta !== undefined && !modifyMeta.readOnly) expect(modifyMeta.reversible).toBe(true);
      expect(deps.registry.listOperations()).toHaveLength(24);
      expect(deps.registry.get('http.websocket')?.meta.custody).toBe('secrets');
      expect(deps.registry.get('http.request')?.meta).toMatchObject({ provider: 'http', custody: 'secrets', reversible: false, resourceAutoPolicy: true });
      await expect(deps.health.pingDatabase()).resolves.toBe(true);
      const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => {
        return true;
      });
      try {
        await expect(deps.executorQueue.enqueueProject('00000000-0000-4000-8000-000000000999')).resolves.toEqual({
          ok: true,
          value: undefined,
        });
        await vi.waitFor(() => {
          expect(stderr).toHaveBeenCalled();
        });
      } finally {
        stderr.mockRestore();
      }
      await expect(
        deps.keyRotation.rotate({ actor: ownerActor, newMasterKeyBase64: Buffer.alloc(31).toString('base64'), dryRun: true }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation' },
      });
      await expect(deps.keyRotation.rotate({ actor: ownerActor, newMasterKeyBase64: Buffer.alloc(32, 2).toString('base64'), dryRun: true })).resolves.toMatchObject({
        ok: true,
        value: { dryRun: true, counts: { total: 0 } },
      });
      await expect(
        deps.keyRotation.rotate({
          newMasterKeyBase64: Buffer.alloc(32, 3).toString('base64'),
          actor: ownerActor,
          dryRun: false,
        }),
      ).resolves.toMatchObject({
        ok: true,
        value: { dryRun: false, counts: { total: 0 } },
      });
      const poolId = deps.ids.nextId();
      const secretId = deps.ids.nextId();
      const ownerEvent = (action: 'secret.pool_created' | 'secret.created' | 'secret.config_changed') => ({
        id: deps.ids.nextId(),
        at: deps.clock.nowIso(),
        actor: ownerActor,
        action,
        subject: {},
        callKind: null,
        payload: { action },
      });
      await expect(
        deps.secrets.createPool({
          pool: { id: poolId, name: 'apis', description: '', createdAt: deps.clock.nowIso(), updatedAt: deps.clock.nowIso() },
          auditEvent: ownerEvent('secret.pool_created'),
        }),
      ).resolves.toMatchObject({ ok: true });
      await expect(
        deps.secrets.create({
          secret: {
            id: secretId,
            poolId,
            name: 'todoist',
            description: '',
            placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
            hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
            extraRequestHeaders: [],
            approvalPolicy: 'batch',
            rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
            graceSeconds: 0,
            createdAt: deps.clock.nowIso(),
          },
          value: { kind: 'token', value: 'composed-secret-value-0001' },
          auditEvent: ownerEvent('secret.created'),
        }),
      ).resolves.toMatchObject({ ok: true });
      const secretMetadata: SecretMetadataPort = deps.secrets;
      const lookupMeta = {
        id: 'outbound.lookup',
        provider: 'outbound',
        version: '1',
        title: 'Lookup',
        scopes: [],
        input: z.strictObject({}),
        constrainable: [],
        idempotent: false,
        readOnly: false,
        reversible: false,
        riskClass: 'irreversible',
        custody: 'secrets',
      } satisfies SecretsOperationMeta;
      const lookup: SecretsOperationDescriptor = {
        meta: lookupMeta,
        handlers: secretsCustodyHandlers({
          resourceSelector: () => [],
          execute: async (ctx) => {
            const pool = await ctx.secrets.findPoolByName('apis');
            const byName = pool === null ? null : await ctx.secrets.findByName({ poolId: pool.id, name: 'todoist' });
            const byId = await ctx.secrets.findById(secretId);
            return ok({ byName: JSON.stringify(byName), byId: byId?.secret.name ?? null, portKeys: Object.keys(ctx.secrets).sort() });
          },
          preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Lookup', value: 1 }, untrusted: [] })),
        }),
      };
      const binding = providerContextFor(lookup, {
        auditEvents: deps.auditEvents,
        clock: deps.clock,
        connection: null,
        credentialId: null,
        egress: null,
        executionMode: null,
        ids: deps.ids,
        operationRecordId: null,
        quota: unmeteredQuota,
        secrets: secretMetadata,
        tokenSupplier: deps.tokenSupplier,
      });
      if (!binding.ok) throw new Error(binding.error.message);
      const executed = await binding.value.handlers.execute({}, null);
      if (!executed.ok) throw new Error(executed.error.message);
      const looked = z.object({ byName: z.string(), byId: z.string(), portKeys: z.string().array() }).parse(executed.value);
      expect(Object.keys(deps.secrets)).toEqual(expect.arrayContaining(['rotate', 'revoke', 'deletePool']));
      expect(looked.portKeys).toEqual(['findById', 'findByName', 'findPoolByName']);
      expect(looked.byId).toBe('todoist');
      expect(looked.byName).toContain(secretId);
      expect(looked.byName).not.toContain('composed-secret-value-0001');
      expect(looked.byName).not.toContain('valueCipher');
      await expect(deps.keyRotation.rotate({ actor: ownerActor, newMasterKeyBase64: Buffer.alloc(32, 5).toString('base64'), dryRun: true })).resolves.toMatchObject({
        ok: true,
        value: { counts: { secretValues: 1 } },
      });
      await expect(deps.keyRotation.rotate({ actor: ownerActor, newMasterKeyBase64: Buffer.alloc(32, 6).toString('base64'), dryRun: false })).resolves.toMatchObject({
        ok: true,
        value: { dryRun: false, counts: { secretValues: 1 } },
      });
      await expect(
        deps.secrets.updateConfig({
          secretId,
          patch: { placement: { kind: 'query', name: 'token' } },
          updatedAt: deps.clock.nowIso(),
          auditEvent: () => ownerEvent('secret.config_changed'),
        }),
      ).resolves.toMatchObject({ ok: true, value: { secret: { configVersion: 2 } } });
      deps.maintenance.rotateEncryptedBlobs =() => Promise.reject(new Error('rotation failed'));
      await expect(
        deps.keyRotation.rotate({
          newMasterKeyBase64: Buffer.alloc(32, 4).toString('base64'),
          actor: ownerActor,
          dryRun: false,
        }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'internal' },
      });
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('derives the allowed browser origins from the bound hosts, ZTAB_PORT and the public origin', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-origins-'));
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      ZTAB_HOST: '::1',
      ZTAB_PORT: '47411',
      ZTAB_PUBLIC_ORIGIN: 'https://bridge.example.test/',
      ...withFakeDrive,
    });
    await migrate(env);
    const deps = await compose(env);
    try {
      expect(deps.allowedOrigins).toEqual([
        'http://127.0.0.1:47411',
        'http://localhost:47411',
        'http://[::1]:47411',
        'http://bridge.example.test:47411',
        'https://bridge.example.test',
      ]);
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('maps backup configuration and anchor edge cases without leaking secrets', async () => {
    const backupDir = await mkdtemp(join(tmpdir(), 'ztab-compose-backup-out-'));
    const anchorDir = await mkdtemp(join(tmpdir(), 'ztab-compose-backup-anchor-'));
    const anchorFile = join(anchorDir, 'audit.anchor');
    const currentMasterKeyKid = () => 'master-key-kid';
    const attestation = { version: '0.1.0', sha: 'compose-test' };
    const archiveHead = (): ReturnType<ArchiveHeadReader> => Promise.resolve(ok({ seq: 0, hash: genesisHash }));
    const createPort = (input: {
      db?: BackupDbInput;
      backupDir?: string;
      auditAnchorFile?: string;
      dbDriver?: 'pglite' | 'postgres';
    }) => {
      const db = input.db ?? fakeBackupDb();
      return backupPort({
        backupDir: input.backupDir ?? backupDir,
        auditAnchorFile: input.auditAnchorFile ?? anchorFile,
        dbDriver: input.dbDriver ?? 'pglite',
        db,
        currentMasterKeyKid,
        masterKey: () => masterKey,
        attestation,
        archiveHead: () => db.repositories.auditEvents.verifyChain(),
      });
    };
    try {
      await expect(
        createPort({ dbDriver: 'postgres' }).create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Backups are supported only with ZTAB_DB_DRIVER=pglite' },
      });
      await expect(
        backupPort({
          backupDir: undefined,
          auditAnchorFile: anchorFile,
          dbDriver: 'pglite',
          db: fakeBackupDb(),
          currentMasterKeyKid,
          masterKey: () => masterKey,
          attestation,
          archiveHead,
        }).list(),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'ZTAB_BACKUP_DIR is unset' },
      });
      await expect(
        backupPort({
          backupDir: undefined,
          auditAnchorFile: anchorFile,
          dbDriver: 'pglite',
          db: fakeBackupDb(),
          currentMasterKeyKid,
          masterKey: () => masterKey,
          attestation,
          archiveHead,
        }).create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'ZTAB_BACKUP_DIR is unset' },
      });
      await expect(
        backupPort({
          backupDir,
          auditAnchorFile: undefined,
          dbDriver: 'pglite',
          db: fakeBackupDb(),
          currentMasterKeyKid,
          masterKey: () => masterKey,
          attestation,
          archiveHead,
        }).create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'ZTAB_AUDIT_ANCHOR_FILE is unset' },
      });
      await expect(
        createPort({ db: fakeBackupDb({ dump: null }) }).create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'PGlite backup support is unavailable' },
      });

      await expect(createPort({}).list()).resolves.toEqual({ ok: true, value: { backups: [] } });
      await mkdir(join(backupDir, 'ignored'));
      await writeFile(join(backupDir, 'ignored', 'manifest.json'), '{}');
      const port = createPort({ db: fakeBackupDb() });
      const first = await port.create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' });
      const second = await port.create({ actor: ownerActor, nowIso: '2026-09-22T08:00:00.000Z' });
      expect(first.ok).toBe(true);
      expect(second.ok).toBe(true);
      if (first.ok && second.ok) {
        expect(first.value.directory).not.toBe(second.value.directory);
        expect(first.value.manifest).toMatchObject({
          format: 'ztab-backup/2',
          appVersion: '0.1.0',
          commit: 'compose-test',
          archiveFile: 'pgdata.tar.gz',
          masterKeyKid: 'master-key-kid',
        });
        if (first.value.manifest.format !== 'ztab-backup/2') throw new Error('expected signed manifest');
        expect(typeof first.value.manifest.manifestMac).toBe('string');
        expect(first.value.manifest.archiveBytes).toBeGreaterThan(0);
        const archive = await readFile(join(first.value.directory, first.value.manifest.archiveFile));
        expect(first.value.manifest.archiveSha256).toBe(sha256Hex(archive));
        expect((await stat(backupDir)).mode & 0o777).toBe(0o700);
        expect((await stat(first.value.directory)).mode & 0o777).toBe(0o700);
        expect((await stat(join(first.value.directory, 'manifest.json'))).mode & 0o777).toBe(0o600);
        const backupFileNames = await readdir(first.value.directory);
        const backupFileContents = await Promise.all(backupFileNames.map((name) => readFile(join(first.value.directory, name), 'utf8')));
        expect([first.value.directory, ...backupFileNames, ...backupFileContents].join('\n')).not.toMatch(
          /ZTAB_MASTER_KEY|ztabo_|ztabs_|ztab_[0-9a-f-]+_/u,
        );
      }
      const backups = await port.list();
      expect(backups.ok).toBe(true);
      if (backups.ok) expect(backups.value.backups).toHaveLength(2);
      const backupEntries = await readdir(backupDir);
      expect(backupEntries.filter((name) => name.startsWith('ztab-backup-')).sort()).toEqual([
        'ztab-backup-2026-09-22T08-00-00-000Z',
        'ztab-backup-2026-09-22T08-00-00-000Z-2',
      ]);
      const anchorTail = (await readFile(anchorFile, 'utf8')).trim().split(/\r?\n/u).at(-1);
      if (second.ok) expect(anchorTail).toBe(JSON.stringify(second.value.manifest.auditHead));

      const regressionAnchor = join(anchorDir, 'regression.anchor');
      await writeFile(regressionAnchor, `${JSON.stringify({ seq: 9, hash: 'future' })}\n`, { mode: 0o600 });
      await expect(
        createPort({ auditAnchorFile: regressionAnchor, db: fakeBackupDb() }).create({
          actor: ownerActor,
          nowIso: '2026-09-22T08:00:00.000Z',
        }),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'internal', message: 'audit chain head regressed: anchor seq=9 hash=future' },
      });
    } finally {
      await rm(backupDir, { recursive: true, force: true });
      await rm(anchorDir, { recursive: true, force: true });
    }
  });

  it('creates and verifies backups under a read-only parent', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-backup-readonly-'));
    const parent = join(root, 'readonly');
    const backupDir = join(parent, 'backups');
    const db = fakeBackupDb();
    const archiveHead = vi.fn<ArchiveHeadReader>(() => db.repositories.auditEvents.verifyChain());
    try {
      await mkdir(backupDir, { recursive: true });
      await chmod(parent, 0o555);
      const backups = backupFixture(root, { backupDir, db, archiveHead });
      await expect(backups.createScheduled('2026-09-22T08:00:00.000Z', 1)).resolves.toMatchObject({ ok: true });
      expect(archiveHead).toHaveBeenCalledWith(expect.any(Buffer), backupDir);
      expect(await readdir(backupDir)).toEqual(['ztab-backup-2026-09-22T08-00-00-000Z']);
    } finally {
      await chmod(parent, 0o755);
      await rm(root, { recursive: true, force: true });
    }
  });

  it('hides staged backups even when they contain a valid manifest', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-backup-staged-list-'));
    try {
      const backups = backupFixture(root);
      const first = await backups.createScheduled('2026-09-22T08:00:00.000Z', 1);
      if (!first.ok) throw new Error('expected a verified backup');
      const staged = join(root, 'backups', '.ztab-backup-write-in-progress');
      await mkdir(staged);
      await copyFile(join(first.value.directory, 'manifest.json'), join(staged, 'manifest.json'));
      await expect(backups.list()).resolves.toEqual({ ok: true, value: { backups: [first.value] } });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('removes abandoned write and verify directories on startup', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-backup-staged-restore-'));
    const backupDir = join(root, 'backups');
    const savedAt = '2026-09-22T08:00:00.000Z';
    try {
      const first = await backupFixture(root).createScheduled(savedAt, 1);
      if (!first.ok) throw new Error('expected a verified backup');
      for (const name of ['.ztab-backup-write-stale', '.ztab-backup-verify-stale', '.ztab-backup-other']) {
        const directory = join(backupDir, name);
        await mkdir(directory);
        await writeFile(join(directory, 'part'), 'unfinished');
      }
      const backups = backupFixture(root);
      await backups.restoreLastVerifiedBackupAt();
      expect(backups.lastVerifiedBackupAt()).toBe(savedAt);
      expect((await readdir(backupDir)).sort()).toEqual(['.ztab-backup-other', 'ztab-backup-2026-09-22T08-00-00-000Z']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('retains only the newest verified backups after a replacement verifies and recovers their time from disk', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-compose-retention-'));
    const backupDir = join(root, 'backups');
    const auditAnchorFile = join(root, 'audit.anchor');
    const db = fakeBackupDb();
    const archiveHead = vi.fn<ArchiveHeadReader>(() => db.repositories.auditEvents.verifyChain());
    const port = () => backupPort({
      backupDir,
      auditAnchorFile,
      dbDriver: 'pglite',
      db,
      currentMasterKeyKid: () => 'master-key-kid',
      masterKey: () => masterKey,
      attestation: { version: '0.1.0', sha: 'compose-test' },
      archiveHead,
    });
    const times = ['2026-09-22T08:00:00.000Z', '2026-09-22T14:00:00.000Z', '2026-09-22T20:00:00.000Z'] as const;
    try {
      const backups = port();
      const first = await backups.createScheduled(times[0], 2);
      const second = await backups.createScheduled(times[1], 2);
      if (!first.ok || !second.ok) throw new Error('expected verified backups');
      expect(backups.lastVerifiedBackupAt()).toBe(times[1]);
      archiveHead.mockResolvedValueOnce(err(internal('unverifiable archive')));
      await expect(backups.createScheduled(times[2], 2)).resolves.toMatchObject({ ok: false });
      expect(backups.lastVerifiedBackupAt()).toBe(times[1]);
      expect((await readdir(backupDir)).sort()).toHaveLength(2);
      await mkdir(join(backupDir, 'unrelated'));
      const third = await backups.createScheduled(times[2], 2);
      if (!third.ok) throw new Error('expected a verified replacement');
      await expect(stat(first.value.directory)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await stat(second.value.directory)).isDirectory()).toBe(true);
      expect((await stat(join(backupDir, 'unrelated'))).isDirectory()).toBe(true);
      await writeFile(join(third.value.directory, third.value.manifest.archiveFile), 'corrupted after publication');
      const restarted = port();
      await restarted.restoreLastVerifiedBackupAt();
      expect(restarted.lastVerifiedBackupAt()).toBe(times[1]);
      const events = await db.repositories.auditEvents.list();
      expect(events.at(-1)?.actor).toEqual({ kind: 'system' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not publish or prune when staged backup verification fails after a valid archive head', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-backup-staged-verify-'));
    const backupDir = join(root, 'backups');
    const migrationsHead = vi.fn(() => Promise.resolve('migration-head'));
    const db = { ...fakeBackupDb(), migrationsHead };
    const archiveHead = vi.fn<ArchiveHeadReader>(() => db.repositories.auditEvents.verifyChain());
    const [firstAt, secondAt, failedAt] = ['2026-09-22T08:00:00.000Z', '2026-09-22T14:00:00.000Z', '2026-09-22T20:00:00.000Z'] as const;
    try {
      const backups = backupFixture(root, { db, archiveHead });
      await expect(backups.createScheduled(firstAt, 2)).resolves.toMatchObject({ ok: true });
      await expect(backups.createScheduled(secondAt, 2)).resolves.toMatchObject({ ok: true });
      const published = (await readdir(backupDir)).sort();
      expect(published).toHaveLength(2);

      migrationsHead.mockImplementationOnce(async () => {
        const staged = (await readdir(backupDir)).find((name) => name.startsWith('.ztab-backup-write-'));
        if (staged === undefined) throw new Error('expected a staged backup');
        await writeFile(join(backupDir, staged, 'pgdata.tar.gz'), 'corrupted during staging');
        return 'migration-head';
      });
      await expect(backups.createScheduled(failedAt, 1)).resolves.toMatchObject({
        ok: false,
        error: { code: 'internal', message: 'Backup verification failed' },
      });
      expect(archiveHead).toHaveBeenCalledTimes(3);
      expect(backups.lastVerifiedBackupAt()).toBe(secondAt);
      expect((await readdir(backupDir)).sort()).toEqual(published);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it.each([
    ['shortened', (mac: string) => mac.slice(0, -2)],
    ['suffixed', (mac: string) => `${mac}zz`],
  ] as const)('skips a backup with a %s MAC for both recovery and retention', async (_damage, changeMac) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-backup-damaged-mac-'));
    const db = fakeBackupDb();
    const [olderAt, damagedAt, replacementAt] = ['2026-09-22T08:00:00.000Z', '2026-09-22T14:00:00.000Z', '2026-09-22T20:00:00.000Z'] as const;
    try {
      const backups = backupFixture(root, { db });
      const older = await backups.createScheduled(olderAt, 2);
      const damaged = await backups.createScheduled(damagedAt, 2);
      if (!older.ok || !damaged.ok || damaged.value.manifest.format !== 'ztab-backup/2') throw new Error('expected signed backups');
      await writeFile(join(damaged.value.directory, 'manifest.json'), JSON.stringify({
        ...damaged.value.manifest,
        manifestMac: changeMac(damaged.value.manifest.manifestMac),
      }));

      const restarted = backupFixture(root, { db });
      await restarted.restoreLastVerifiedBackupAt();
      expect(restarted.lastVerifiedBackupAt()).toBe(olderAt);
      const replacement = await restarted.createScheduled(replacementAt, 1);
      if (!replacement.ok) throw new Error('expected a verified replacement');
      await expect(stat(older.value.directory)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await stat(damaged.value.directory)).isDirectory()).toBe(true);
      expect((await stat(replacement.value.directory)).isDirectory()).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('boots with an unknown backup time when the backup directory cannot be scanned', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-compose-backup-scan-'));
    const backupDir = join(root, 'backups');
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: join(root, 'data'), ZTAB_BACKUP_DIR: backupDir });
    const log = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    try {
      await writeFile(backupDir, 'not a directory');
      await migrate(env);
      const deps = await compose(env);
      try {
        expect(deps.lastVerifiedBackupAt?.()).toBeNull();
        expect(log).toHaveBeenCalledWith(expect.stringContaining('backup.restore_failed'));
      } finally {
        await deps.close();
      }
    } finally {
      log.mockRestore();
      await rm(root, { recursive: true, force: true });
    }
  }, 30_000);

  it('wires scheduled backups, health reporting, retention and timestamp recovery through compose', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-compose-scheduled-backup-'));
    const backupDir = join(root, 'backups');
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: join(root, 'data'),
      ZTAB_BACKUP_DIR: backupDir,
      ZTAB_AUDIT_ANCHOR_FILE: join(root, 'audit.anchor'),
      ZTAB_BACKUP_KEEP: 1,
    });
    const firstAt = '2026-09-22T08:00:00.000Z';
    const secondAt = '2026-09-22T14:00:00.000Z';
    const expectHealthBackupAt = async (deps: Awaited<ReturnType<typeof compose>>, lastVerifiedBackupAt: string | null) => {
      const response = await buildApp(deps).request('/api/health');
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ ok: true, data: { lastVerifiedBackupAt } });
    };
    try {
      await migrate(env);
      const deps = await compose(env);
      try {
        const { scheduledBackup } = deps;
        if (scheduledBackup === undefined) throw new Error('expected scheduled backup wiring');
        await expectHealthBackupAt(deps, null);
        await expect(scheduledBackup(firstAt)).resolves.toMatchObject({ ok: true });
        await expectHealthBackupAt(deps, firstAt);
        const second = await scheduledBackup(secondAt);
        if (!second.ok) throw new Error('expected a verified replacement');
        expect(await readdir(backupDir)).toEqual(['ztab-backup-2026-09-22T14-00-00-000Z']);
      } finally {
        await deps.close();
      }
      const restarted = await compose(env);
      try {
        await expectHealthBackupAt(restarted, secondAt);
      } finally {
        await restarted.close();
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }, 30_000);

  it('wires the fake Gmail adapter only when ZTAB_GMAIL_ADAPTER=fake', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-gmail-'));
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive };
    await migrate(serverEnvSchema.parse(base));

    const connectionId = '123e4567-e89b-42d3-a456-426614174000';
    const real = await compose(serverEnvSchema.parse(base));
    try {
      expect(real.providerAdapters).toEqual({ gmail: 'real', drive: 'fake', http: 'real' });
      await expect(
        real.tokenSupplier.withProviderClient('gmail', connectionId, () => Promise.resolve(ok(true))),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'not_found' },
      });
      const now = '2026-09-22T08:00:00.000Z';
      await real.connections.create({
        id: connectionId,
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['gmail'],
        grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
        refreshToken: 'refresh-token',
        accessToken: 'access-token',
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      });
      await expect(
        real.tokenSupplier.withProviderClient('gmail', connectionId, (client) =>
          Promise.resolve(ok(client instanceof GmailApiPort && !(client instanceof FakeGmailProvider))),
        ),
      ).resolves.toEqual({ ok: true, value: true });
    } finally {
      await real.close();
    }

    const warn = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const fake = await compose(serverEnvSchema.parse({ ...base, ZTAB_GMAIL_ADAPTER: 'fake' }));
    const warnings = warn.mock.calls.flat();
    warn.mockRestore();
    try {
      expect(warnings).toEqual(expect.arrayContaining([expect.stringContaining('ZTAB_GMAIL_ADAPTER=fake')]));
      expect(fake.providerAdapters.gmail).toBe('fake');
      await expect(
        fake.tokenSupplier.withProviderClient('gmail', connectionId, (client) =>
          Promise.resolve(ok(client instanceof FakeGmailProvider)),
        ),
      ).resolves.toEqual({ ok: true, value: true });
    } finally {
      await fake.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('wires both real and fake Drive adapters', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-drive-'));
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc' };
    await migrate(serverEnvSchema.parse({ ...base, ...withFakeDrive }));

    const real = await compose(serverEnvSchema.parse(base));
    try {
      const now = '2026-09-22T08:00:00.000Z';
      const connection = await real.connections.create({
        id: '123e4567-e89b-42d3-a456-426614174010',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['drive'],
        grantedScopes: ['https://www.googleapis.com/auth/drive'],
        refreshToken: 'refresh-token',
        accessToken: 'access-token',
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      });
      await expect(
        real.tokenSupplier.withProviderClient('drive', connection.id, (client) =>
          Promise.resolve(ok(client instanceof DriveApiPort && !(client instanceof FakeDriveProvider))),
        ),
      ).resolves.toEqual({ ok: true, value: true });
    } finally {
      await real.close();
    }

    const fake = await compose(serverEnvSchema.parse({ ...base, ...withFakeDrive }));
    try {
      const now = '2026-09-22T08:00:00.000Z';
      const connection = await fake.connections.create({
        id: '123e4567-e89b-42d3-a456-426614174011',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['drive'],
        grantedScopes: ['https://www.googleapis.com/auth/drive'],
        refreshToken: 'refresh-token',
        accessToken: 'access-token',
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      });
      await expect(
        fake.tokenSupplier.withProviderClient('drive', connection.id, (client) =>
          Promise.resolve(ok(client instanceof DriveApiPort && client instanceof FakeDriveProvider)),
        ),
      ).resolves.toEqual({ ok: true, value: true });
      expect(fake.scopeCoverage['https://www.googleapis.com/auth/drive']).toContain(
        'https://www.googleapis.com/auth/drive.readonly',
      );
      expect(fake.registry.get('drive.files.replaceDocContent')).not.toBeNull();
      const gmailOnly = await fake.connections.create({
        id: '123e4567-e89b-42d3-a456-426614174012',
        label: 'mail',
        accountEmail: 'owner@example.com',
        providers: ['gmail'],
        grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
        refreshToken: 'refresh-token',
        accessToken: 'access-token',
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      });
      await expect(
        fake.tokenSupplier.withProviderClient('drive', gmailOnly.id, () => Promise.resolve(ok(true))),
      ).resolves.toMatchObject({
        ok: false,
        error: { code: 'forbidden', details: { reason: 'provider_not_in_connection', provider: 'drive' } },
      });
    } finally {
      await fake.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('gates replaceDocContent outside the fake Drive adapter until explicitly enabled', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-drive-doc-replace-'));
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc' };
    await migrate(serverEnvSchema.parse({ ...base, ZTAB_DRIVE_ADAPTER: 'fake' }));

    const disabled = await compose(serverEnvSchema.parse(base));
    try {
      expect(disabled.registry.get('drive.files.replaceDocContent')).toBeNull();
    } finally {
      await disabled.close();
    }

    const enabled = await compose(serverEnvSchema.parse({ ...base, ZTAB_DRIVE_ENABLE_DOC_REPLACE: 'true' }));
    try {
      expect(enabled.registry.get('drive.files.replaceDocContent')).not.toBeNull();
    } finally {
      await enabled.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('writes fake Gmail calls to the configured diagnostic log', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-gmail-log-'));
    const logPath = join(dataDir, 'fake-calls.jsonl');
    const base = {
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      APP_COMMIT_SHA: 'abc',
      ZTAB_GMAIL_ADAPTER: 'fake',
      ...withFakeDrive,
      ZTAB_FAKE_GMAIL_CALL_LOG: logPath,
    };
    await migrate(serverEnvSchema.parse(base));
    const deps = await compose(serverEnvSchema.parse(base));
    try {
      const now = '2026-09-22T08:00:00.000Z';
      const connection = await deps.connections.create({
        id: '123e4567-e89b-42d3-a456-426614174001',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['gmail'],
        grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
        refreshToken: 'refresh-token',
        accessToken: 'access-token',
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      });
      await deps.tokenSupplier.withProviderClient('gmail', connection.id, async (client) => {
        if (!(client instanceof FakeGmailProvider)) return ok(false);
        return client.listLabels({});
      });
      await expect(readFile(logPath, 'utf8')).resolves.toContain('"kind":"labels.list"');
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('builds the real egress client by default and the fake one with its call log when ZTAB_HTTP_ADAPTER=fake', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-http-'));
    const logPath = join(dataDir, 'fake-http.jsonl');
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive };
    await migrate(serverEnvSchema.parse(base));
    const now = '2026-11-14T10:00:00.000Z';
    const poolId = '00000000-0000-4000-8000-00000000d001';
    const secretId = '00000000-0000-4000-8000-00000000d002';
    const value = 'compose-planted-value-0123456789';
    const prepared = {
      configVersion: 1,
      method: 'GET',
      scheme: 'https',
      host: 'echo.smoke.test',
      port: 443,
      path: '/echo',
      query: [],
      headers: [],
      body: null,
    } as const;

    const real = await compose(serverEnvSchema.parse(base));
    try {
      expect(real.providerAdapters.http).toBe('real');
      await expect(real.egress.send(prepared, { secretId })).resolves.toMatchObject({
        outcome: { ok: false, error: { code: 'not_found', details: { reason: 'secret_not_found', requestSent: false } } },
      });
    } finally {
      await real.close();
    }

    const warn = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const fake = await compose(serverEnvSchema.parse({ ...base, ZTAB_HTTP_ADAPTER: 'fake', ZTAB_FAKE_HTTP_CALL_LOG: logPath }));
    const warnings = warn.mock.calls.flat();
    warn.mockRestore();
    try {
      expect(warnings).toEqual(expect.arrayContaining([expect.stringContaining('ZTAB_HTTP_ADAPTER=fake')]));
      expect(fake.providerAdapters.http).toBe('fake');
      expect(
        (
          await fake.secrets.createPool({
            pool: { id: poolId, name: 'smoke', description: '', createdAt: now, updatedAt: now },
            auditEvent: { id: '00000000-0000-4000-8000-00000000d003', at: now, actor: ownerActor, action: 'secret.pool_created', subject: {}, callKind: null, payload: {} },
          })
        ).ok,
      ).toBe(true);
      expect(
        (
          await fake.secrets.create({
            secret: {
              id: secretId,
              poolId,
              name: 'echo',
              description: '',
              placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
              hosts: [{ host: 'echo.smoke.test', scheme: 'https' }],
              extraRequestHeaders: [],
              approvalPolicy: 'batch',
              rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
              graceSeconds: 0,
              createdAt: now,
            },
            value: { kind: 'token', value },
            auditEvent: { id: '00000000-0000-4000-8000-00000000d004', at: now, actor: ownerActor, action: 'secret.created', subject: { secretId }, callKind: null, payload: {} },
          })
        ).ok,
      ).toBe(true);
      const call = await fake.egress.send(prepared, { secretId });
      expect(call.outcome).toMatchObject({ ok: true, value: { secret: { id: secretId, version: 1 }, response: { status: 200 } } });
      expect(JSON.stringify(call)).toContain('[ztab-secret:smoke/echo]');
      expect(JSON.stringify(call)).not.toContain(value);
      const log = await readFile(logPath, 'utf8');
      expect(log.trim().split('\n')).toHaveLength(1);
      expect(log).toContain('"host":"echo.smoke.test"');
      expect(log).not.toContain(value);
      await expect(fake.secretHealth()).resolves.toEqual({ insecureTransportRules: 0, queryPlacements: 0, overdueGraceVersions: 0, autoPolicyUsable: [] });
      expect(
        (
          await fake.secrets.create({
            secret: {
              id: '00000000-0000-4000-8000-00000000d005',
              poolId,
              name: 'legacy',
              description: '',
              placement: { kind: 'query', name: 'key' },
              hosts: [{ host: 'legacy.smoke.test', scheme: 'http' }],
              extraRequestHeaders: [],
              approvalPolicy: 'batch',
              rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
              graceSeconds: 0,
              createdAt: now,
            },
            value: { kind: 'token', value },
            auditEvent: { id: '00000000-0000-4000-8000-00000000d006', at: now, actor: ownerActor, action: 'secret.created', subject: { secretId: '00000000-0000-4000-8000-00000000d005' }, callKind: null, payload: {} },
          })
        ).ok,
      ).toBe(true);
      await expect(fake.secretHealth()).resolves.toEqual({ insecureTransportRules: 1, queryPlacements: 1, overdueGraceVersions: 0, autoPolicyUsable: [] });
    } finally {
      await fake.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('reads the TLS environment flags doctor reports from the process environment', async () => {
    expect(tlsEnvironmentFlags({})).toEqual({ rejectUnauthorizedDisabled: false, extraCaCertsSet: false });
    expect(tlsEnvironmentFlags({ NODE_TLS_REJECT_UNAUTHORIZED: '0' })).toEqual({ rejectUnauthorizedDisabled: true, extraCaCertsSet: false });
    expect(tlsEnvironmentFlags({ NODE_TLS_REJECT_UNAUTHORIZED: '1', NODE_EXTRA_CA_CERTS: '' })).toEqual({ rejectUnauthorizedDisabled: false, extraCaCertsSet: false });
    expect(tlsEnvironmentFlags({ NODE_EXTRA_CA_CERTS: '/etc/stub-ca.pem' })).toEqual({ rejectUnauthorizedDisabled: false, extraCaCertsSet: true });

    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-tls-env-'));
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive };
    await migrate(serverEnvSchema.parse(base));
    vi.stubEnv('NODE_TLS_REJECT_UNAUTHORIZED', '0');
    vi.stubEnv('NODE_EXTRA_CA_CERTS', '/etc/stub-ca.pem');
    try {
      const deps = await compose(serverEnvSchema.parse(base));
      try {
        expect(deps.tlsEnvironment).toEqual({ rejectUnauthorizedDisabled: true, extraCaCertsSet: true });
      } finally {
        await deps.close();
      }
    } finally {
      vi.unstubAllEnvs();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('builds a real OAuth client only when the Google client credentials are configured', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-oauth-'));
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive };
    await migrate(serverEnvSchema.parse(base));

    const unconfigured = await compose(serverEnvSchema.parse(base));
    try {
      expect(unconfigured.connectionAuth.createAuthorization({ scopes: [] })).toMatchObject({
        ok: false,
        error: { code: 'internal' },
      });
    } finally {
      await unconfigured.close();
    }

    const configured = await compose(
      serverEnvSchema.parse({
        ...base,
        GOOGLE_CLIENT_ID: 'client-id.apps.googleusercontent.com',
        GOOGLE_CLIENT_SECRET: 'client-secret',
      }),
    );
    try {
      const authorization = configured.connectionAuth.createAuthorization({
        scopes: ['https://www.googleapis.com/auth/gmail.modify'],
      });
      expect(authorization.ok).toBe(true);
      if (!authorization.ok) throw new Error('expected an authorization');
      expect(authorization.value.authUrl).toContain('https://accounts.google.com/o/oauth2/v2/auth');
      expect(authorization.value.authUrl).toContain('code_challenge_method=S256');
    } finally {
      await configured.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses to compose when audit verification fails', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-broken-audit-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, APP_COMMIT_SHA: 'abc', ...withFakeDrive });
    await migrate(env);
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      const event = await db.repositories.auditEvents.append({
        id: '00000000-0000-4000-8000-000000000401',
        at: '2026-09-22T08:00:00.000Z',
        actor: { kind: 'system' },
        action: 'project.created',
        subject: { projectId: '00000000-0000-4000-8000-000000000402' },
        callKind: null,
        payload: { projectId: '00000000-0000-4000-8000-000000000402' },
      });
      await db.execute(sql`update audit_events set hash = ${'broken'} where id = ${event.id}`);
    } finally {
      await db.close();
    }
    try {
      await expect(compose(env)).rejects.toThrow('Audit chain broken');
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses a key that cannot decrypt any ledger payload before owner setup', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-wrong-key-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    const otherKey = Buffer.alloc(32, 9).toString('base64');
    await migrate(env);
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.repositories.auditEvents.append({
        id: '00000000-0000-4000-8000-000000000403',
        at: '2026-09-22T08:00:00.000Z',
        actor: { kind: 'system' },
        action: 'owner.initialised',
        subject: {},
        callKind: null,
        payload: { fixture: 'encrypted' },
      });
    } finally {
      await db.close();
    }
    try {
      const wrongKeyEnv = serverEnvSchema.parse({ ZTAB_MASTER_KEY: otherKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
      const cause: unknown = await compose(wrongKeyEnv).catch((error: unknown) => error);
      expect(cause).toBeInstanceOf(Error);
      if (!(cause instanceof Error)) throw new Error('expected key mismatch');
      expect(cause.message).toMatch(/does not match any encrypted ledger payload/u);
      expect(cause.message).not.toContain(otherKey);
      expect(cause.message).not.toContain(masterKey);
      await expect(stat(join(dataDir, 'owner-setup-code'))).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses legacy unbound ciphertext at boot until the flagged migration upgrades it', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-legacy-cipher-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(env);
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      const event = await db.repositories.auditEvents.append({
        id: '00000000-0000-4000-8000-000000000404',
        at: '2026-09-22T08:00:00.000Z',
        actor: { kind: 'system' },
        action: 'owner.initialised',
        subject: {},
        callKind: null,
        payload: { fixture: 'legacy' },
      });
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', Buffer.from(masterKey, 'base64'), iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify({ fixture: 'legacy' }), 'utf8'), cipher.final()]);
      const legacy = { v: 1, kid: keyIdForMasterKey(masterKey), iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
      await db.execute(sql`update audit_events set payload = ${JSON.stringify(legacy)}::jsonb where id = ${event.id}`);
    } finally {
      await db.close();
    }
    try {
      await expect(compose(env)).rejects.toThrow(/1 legacy encrypted payloads.*--upgrade-legacy-ciphertext/u);
      await expect(stat(join(dataDir, 'owner-setup-code'))).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(migrate(env)).resolves.toBe(0);
      await expect(compose(env)).rejects.toThrow('--upgrade-legacy-ciphertext');
      await expect(migrate(env, { upgradeLegacyCiphertext: true })).resolves.toBe(1);
      const deps = await compose(env);
      try {
        expect(deps.auditHead.seq).toBe(1);
      } finally {
        await deps.close();
      }
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('boots an empty ledger with a different valid master key', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-empty-key-'));
    const firstEnv = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(firstEnv);
    const nextEnv = serverEnvSchema.parse({ ZTAB_MASTER_KEY: Buffer.alloc(32, 9).toString('base64'), ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    const deps = await compose(nextEnv);
    try {
      expect(deps.auditHead.seq).toBe(0);
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses a regressed anchor before any boot side effect touches the ledger', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-regressed-anchor-'));
    const anchorFile = join(dataDir, 'audit.anchor');
    const setupCodeFile = join(dataDir, 'owner-setup-code');
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      ZTAB_AUDIT_ANCHOR_FILE: anchorFile,
      APP_COMMIT_SHA: 'abc',
      ...withFakeDrive,
    });
    await migrate(env);
    const now = '2026-09-22T08:00:00.000Z';
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.repositories.operationRecords.create({
        id: '00000000-0000-4000-8000-000000000411',
        projectId: null,
        sequence: null,
        operationId: 'gmail.messages.modify',
        kind: 'write',
        clientRef: null,
        input: { id: 'msg-1' },
        inputHash: 'hash',
        status: 'executing',
        preState: null,
        preStateHash: null,
        preStatePurgedAt: null,
        preview: null,
        previewedAt: null,
        resultPreview: null,
        result: null,
        error: null,
        attempts: 1,
        undoesOperationId: null,
        undoneByOperationId: null,
        boundRegistryVersion: '1',
        proposedAt: now,
        decidedAt: now,
        startedAt: now,
        finishedAt: null,
      });
    } finally {
      await db.close();
    }
    await writeFile(anchorFile, `${JSON.stringify({ seq: 9, hash: 'future' })}\n`, { mode: 0o600 });

    try {
      await expect(compose(env)).rejects.toThrow('audit chain head regressed: anchor seq=9 hash=future');
      const after = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
      try {
        await expect(after.repositories.auditEvents.list()).resolves.toEqual([]);
        await expect(after.repositories.operationRecords.findById('00000000-0000-4000-8000-000000000411')).resolves.toMatchObject({
          status: 'executing',
        });
      } finally {
        await after.close();
      }
      await expect(stat(setupCodeFile)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses to compose when the master key is malformed', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-bad-key-'));
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: Buffer.alloc(31).toString('base64'), ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    try {
      await expect(compose(env)).rejects.toThrow('ZTAB_MASTER_KEY must be a 32-byte base64 value');
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });

  it('replaces leftover setup-code files without following planted symlinks', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-setup-'));
    const target = join(dataDir, 'target');
    const setupCodeFile = join(dataDir, 'owner-setup-code');
    await writeFile(target, 'do-not-touch');
    await symlink(target, setupCodeFile);
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(env);
    const deps = await compose(env);
    try {
      const setupCode = await readFile(setupCodeFile, 'utf8');
      expect(setupCode).toMatch(/^ztabs_/u);
      await expect(readFile(target, 'utf8')).resolves.toBe('do-not-touch');
      expect((await lstat(setupCodeFile)).isSymbolicLink()).toBe(false);
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses setup-code bootstrap when the parent directory is not private', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-mode-'));
    await chmod(dataDir, 0o700);
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(env);
    await chmod(dataDir, 0o755);
    try {
      await expect(compose(env)).rejects.toThrow('ZTAB_DB_PATH must have mode 0700');
    } finally {
      await chmod(dataDir, 0o700);
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses setup-code bootstrap when a custom parent directory is not private', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-data-'));
    const setupDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-custom-'));
    await chmod(dataDir, 0o700);
    await chmod(setupDir, 0o755);
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      ...withFakeDrive,
      ZTAB_OWNER_SETUP_CODE_FILE: join(setupDir, 'owner-setup-code'),
    });
    await migrate(env);
    try {
      await expect(compose(env)).rejects.toThrow('ZTAB_OWNER_SETUP_CODE_FILE parent must have mode 0700');
    } finally {
      await chmod(setupDir, 0o700).catch(() => {});
      await rm(dataDir, { recursive: true, force: true });
      await rm(setupDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses setup-code bootstrap when a custom parent directory is owned by another uid', async () => {
    const getuid = process.getuid;
    if (getuid === undefined) return;
    const realUid = getuid();
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-data-'));
    const setupDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-uid-'));
    await chmod(dataDir, 0o700);
    await chmod(setupDir, 0o700);
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      ...withFakeDrive,
      ZTAB_OWNER_SETUP_CODE_FILE: join(setupDir, 'owner-setup-code'),
    });
    await migrate(env);
    process.getuid = () => realUid + 1;
    try {
      await expect(compose(env)).rejects.toThrow('ZTAB_OWNER_SETUP_CODE_FILE parent must be owned by the server uid');
    } finally {
      process.getuid = getuid;
      await rm(dataDir, { recursive: true, force: true });
      await rm(setupDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses setup-code bootstrap when the configured file path is a directory', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-owner-file-'));
    const setupCodeFile = join(dataDir, 'owner-setup-code');
    await mkdir(setupCodeFile);
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir, ...withFakeDrive });
    await migrate(env);
    try {
      await expect(compose(env)).rejects.toThrow(/operation not permitted|illegal operation|is a directory/iu);
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('refuses to boot with notifications on unless the secret file is private and at least 32 bytes', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-notify-refuse-'));
    const secretFile = join(dataDir, 'webhook-secret');
    const envWith = (file: string) =>
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DB_PATH: dataDir,
        ...withFakeDrive,
        ZTAB_NOTIFY_WEBHOOK_URL: 'https://hooks.example.com/ztab',
        ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: file,
      });
    try {
      await migrate(envWith(secretFile));
      await expect(compose(envWith(secretFile))).rejects.toThrow('ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must be an existing regular file');
      await writeFile(secretFile, 'x'.repeat(40), { mode: 0o644 });
      await chmod(secretFile, 0o644);
      await expect(compose(envWith(secretFile))).rejects.toThrow('ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must have mode 0600');
      await writeFile(secretFile, 'short');
      await chmod(secretFile, 0o600);
      await expect(compose(envWith(secretFile))).rejects.toThrow('ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must hold at least 32 bytes');
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);

  it('reconciles submitted projects lacking a delivery at boot and notifies an executor crash', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-compose-notify-'));
    const secretFile = join(dataDir, 'webhook-secret');
    await writeFile(secretFile, 's'.repeat(48), { mode: 0o600 });
    const bodies: string[] = [];
    const receiver = createServer((request, response) => {
      const chunks: Buffer[] = [];
      request.on('data', (chunk: Buffer) => chunks.push(chunk));
      request.on('end', () => {
        bodies.push(Buffer.concat(chunks).toString('utf8'));
        response.writeHead(204).end();
      });
    });
    await new Promise<void>((resolve) => {
      receiver.listen(0, '127.0.0.1', resolve);
    });
    const address = receiver.address();
    const port = typeof address === 'object' && address !== null ? address.port : 0;
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_PATH: dataDir,
      ...withFakeDrive,
      ZTAB_NOTIFY_WEBHOOK_URL: `http://127.0.0.1:${String(port)}/hook`,
      ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: secretFile,
    });
    const now = '2026-09-22T08:00:00.000Z';
    const projectId = '00000000-0000-4000-8000-000000000501';
    const connectionId = '00000000-0000-4000-8000-000000000502';
    const events = () => bodies.map((body) => z.object({ event: z.string(), projectId: z.string().optional() }).parse(JSON.parse(body)));
    await migrate(env);
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.repositories.projects.create({
        id: projectId,
        name: 'Quarterly invoices for ACME',
        credentialId: '00000000-0000-4000-8000-000000000503',
        connectionId,
        status: 'submitted',
        note: 'private note',
        createdAt: now,
        submittedAt: now,
        decidedAt: null,
        startedAt: null,
        finishedAt: null,
        expiresAt: null,
        projectHash: 'hash',
        previewedAt: null,
        boundExecutionMode: null,
        boundAllowHighRiskAuto: null,
      });
      await db.repositories.operationRecords.create({
        id: '00000000-0000-4000-8000-000000000504',
        projectId,
        sequence: 1,
        operationId: 'gmail.messages.modify',
        kind: 'write',
        clientRef: null,
        input: { id: 'msg-1', addLabelIds: ['X'] },
        inputHash: 'hash',
        status: 'proposed',
        preState: null,
        preStateHash: null,
        preStatePurgedAt: null,
        preview: null,
        previewedAt: null,
        resultPreview: null,
        result: null,
        error: null,
        attempts: 0,
        undoesOperationId: null,
        undoneByOperationId: null,
        boundRegistryVersion: '1',
        proposedAt: now,
        decidedAt: null,
        startedAt: null,
        finishedAt: null,
      });
    } finally {
      await db.close();
    }
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      const first = await compose(env);
      try {
        expect(first.notifier.enabled).toBe(true);
        await vi.waitFor(() => {
          expect(events()).toEqual([{ event: 'project.awaiting_approval', projectId }]);
        });
        expect(bodies.join('')).not.toMatch(/Quarterly|ACME|private note|msg-1/u);
        await first.executorQueue.enqueueProject('00000000-0000-4000-8000-000000000599');
        await vi.waitFor(() => {
          expect(events().map((event) => event.event)).toEqual(['project.awaiting_approval', 'executor.crashed']);
        });
      } finally {
        await first.close();
      }
      const second = await compose(env);
      try {
        await expect(second.notifier.lastDeliveryFailed()).resolves.toBe(false);
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(events()).toHaveLength(2);
      } finally {
        await second.close();
      }
    } finally {
      stderr.mockRestore();
      await new Promise<void>((resolve) => {
        receiver.close(() => {
          resolve();
        });
      });
      await rm(dataDir, { recursive: true, force: true });
    }
  }, 30_000);
});
