import { createHash, createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import { appendFile, chmod, mkdir, mkdtemp, lstat, readdir, readFile, rename, rm } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

import type { z } from 'zod';

import { createAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb, type DbHandle } from '#adapters/db/client.js';
import { upgradeLegacyCiphertextFlag } from '#adapters/db/migrate.js';
import {
  auditAnchorLine,
  auditRestoreMarkerLine,
  backupManifestSchema,
  backupManifestV2UnsignedSchema,
  corruptAuditAnchorMessage,
  EXIT_CODE_BY_ERROR_CODE,
  firstCorruptAuditAnchorLine,
  parseAuditAnchorHistory,
  type AuditVerifyOutput,
  type BackupCreateOutput,
} from '#core/contract/index.js';
import { canonicalize, conflict, err, internal, ok, validation, type AppError, type Result } from '#core/domain/index.js';

import { readAuditAnchorFile } from './anchor.js';
import { parseEnv } from './env.js';
import { assertServerLockNotLive, serverLockPath } from './server-lock.js';

interface RestoreArgs {
  from: string;
  emptyRoot: string | null;
  apply: boolean;
  allowUnsigned: boolean;
  force: boolean;
  upgradeLegacyCiphertext: boolean;
}

interface RestoredSecret {
  pool: string;
  name: string;
  currentVersion: number;
  revoked: boolean;
}

interface RestoredReleaseGrant {
  credential: string;
  mode: 'approval' | 'lease';
  leaseUntil: string | null;
}

interface RestoredReleaseProfile {
  name: string;
  secret: string;
  grants: readonly RestoredReleaseGrant[];
}

interface RestoreOutput {
  backupDir: string;
  backupCreatedAt: string;
  applied: boolean;
  allowedUnsigned: boolean;
  forced: boolean;
  upgradedLegacyCiphertext: number;
  restoredHead: AuditVerifyOutput;
  restoredSecrets: readonly RestoredSecret[];
  restoredReleaseProfiles: readonly RestoredReleaseProfile[];
  preRestoreDir: string | null;
}

interface RestoreOptions {
  env?: NodeJS.ProcessEnv;
  argv?: readonly string[];
  nowIso?: () => string;
}

const privateDirectoryMode = 0o700;

const sha256Hex = (input: Buffer): string => createHash('sha256').update(input).digest('hex');

const backupManifestMacKey = (masterKey: string): Buffer =>
  Buffer.from(hkdfSync('sha256', Buffer.from(masterKey, 'base64'), Buffer.alloc(0), 'ztab-backup-manifest/1', 32));

const backupManifestMac = (masterKey: string, manifest: z.output<typeof backupManifestV2UnsignedSchema>): string =>
  createHmac('sha256', backupManifestMacKey(masterKey)).update(canonicalize(manifest)).digest('hex');

const constantTimeEqual = (left: string, right: string): boolean => {
  const leftBuffer = Buffer.from(left, 'utf8');
  const rightBuffer = Buffer.from(right, 'utf8');
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
};

const blobFromBuffer = (input: Buffer): Blob => {
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return new Blob([copy]);
};

const restoreArgs = (argv: readonly string[]): Result<RestoreArgs, AppError> => {
  let from: string | null = null;
  let emptyRoot: string | null = null;
  let apply = false;
  let allowUnsigned = false;
  let force = false;
  let upgradeLegacyCiphertext = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--') {
      continue;
    }
    if (arg === '--apply') {
      apply = true;
      continue;
    }
    if (arg === '--force') {
      force = true;
      continue;
    }
    if (arg === '--allow-unsigned') {
      allowUnsigned = true;
      continue;
    }
    if (arg === upgradeLegacyCiphertextFlag) {
      upgradeLegacyCiphertext = true;
      continue;
    }
    if (arg === '--allow-empty-root') {
      const value = argv[index + 1];
      if (value === undefined) return err(validation('--allow-empty-root requires a volume directory'));
      emptyRoot = value;
      index += 1;
      continue;
    }
    if (arg === '--from') {
      const value = argv[index + 1];
      if (value === undefined) return err(validation('--from requires a backup directory'));
      from = value;
      index += 1;
      continue;
    }
    return err(validation(`Unknown restore option ${arg}`));
  }
  if (from === null) return err(validation('restore requires --from <dir>'));
  if (emptyRoot !== null && !apply) return err(validation('--allow-empty-root requires --apply'));
  return ok({ from, emptyRoot, apply, allowUnsigned, force, upgradeLegacyCiphertext });
};

const loadBackup = async (directory: string): Promise<Result<BackupCreateOutput, AppError>> => {
  try {
    const manifest = backupManifestSchema.parse(JSON.parse(await readFile(join(directory, 'manifest.json'), 'utf8')));
    return ok({ directory, manifest });
  } catch {
    return err(validation('Backup manifest is invalid'));
  }
};

const readVerifiedArchive = async (backup: BackupCreateOutput): Promise<Result<Buffer, AppError>> => {
  try {
    const archive = await readFile(join(backup.directory, backup.manifest.archiveFile));
    if (sha256Hex(archive) !== backup.manifest.archiveSha256) {
      return err(validation('Backup archive hash does not match the manifest'));
    }
    return ok(archive);
  } catch {
    return err(validation('Backup archive is unreadable'));
  }
};

const verifyManifestSignature = (masterKey: string, backup: BackupCreateOutput, allowUnsigned: boolean): Result<void, AppError> => {
  if (backup.manifest.format === 'ztab-backup/1') {
    return allowUnsigned ? ok(undefined) : err(validation('Backup manifest signature is invalid'));
  }
  const { manifestMac: actual, ...unsigned } = backup.manifest;
  const expected = backupManifestMac(masterKey, backupManifestV2UnsignedSchema.parse(unsigned));
  return constantTimeEqual(actual, expected) ? ok(undefined) : err(validation('Backup manifest signature is invalid'));
};

const verifyMasterKeyKid = (masterKey: string, backupKid: string): Result<void, AppError> =>
  keyIdForMasterKey(masterKey) === backupKid
    ? ok(undefined)
    : err(validation(`Backup was taken under master key id ${backupKid}; set ZTAB_MASTER_KEY to that key`));

const verifyRestoredHead = (actual: AuditVerifyOutput, expected: AuditVerifyOutput): Result<AuditVerifyOutput, AppError> =>
  actual.seq === expected.seq && actual.hash === expected.hash
    ? ok(actual)
    : err(internal('Restored audit head does not match the backup manifest'));

const verifyAnchors = async (
  anchorContents: string,
  head: AuditVerifyOutput,
  findBySeq: (seq: number) => Promise<{ hash: string } | null>,
): Promise<Result<{ forceRequired: boolean }, AppError>> => {
  const corrupt = firstCorruptAuditAnchorLine(anchorContents);
  if (corrupt !== null) return err(internal(corruptAuditAnchorMessage(corrupt)));
  let forceRequired = false;
  for (const anchor of parseAuditAnchorHistory(anchorContents).anchorsSinceLastRestore) {
    if (anchor.seq === 0) continue;
    if (anchor.seq > head.seq) {
      forceRequired = true;
      continue;
    }
    const anchored = await findBySeq(anchor.seq);
    if (anchored === null || anchored.hash !== anchor.hash) {
      return err(internal(`audit chain head regressed: anchor seq=${String(anchor.seq)} hash=${anchor.hash}`));
    }
  }
  return ok({ forceRequired });
};

const bindLegacyCiphertext = async (
  legacyCiphertext: DbHandle['legacyCiphertext'],
  upgrade: boolean,
): Promise<Result<number, AppError>> => {
  if (!upgrade) {
    const legacy = await legacyCiphertext.count();
    return legacy === 0
      ? ok(0)
      : err(conflict(`Backup holds ${String(legacy)} legacy encrypted payloads without context binding; rerun restore with ${upgradeLegacyCiphertextFlag}`));
  }
  try {
    return ok((await legacyCiphertext.upgrade()).total);
  } catch {
    return err(internal('Legacy encrypted payload failed authentication; the backup was not restored'));
  }
};

const appendRestoreMarker = async (input: {
  anchorFile: string;
  at: string;
  backupDir: string;
  forceRequired: boolean;
  head: AuditVerifyOutput;
  unsignedManifest: boolean;
}): Promise<Result<void, AppError>> => {
  try {
    await appendFile(
      input.anchorFile,
      `${auditRestoreMarkerLine({
        kind: 'restore',
        at: input.at,
        from: input.backupDir,
        forced: input.forceRequired,
        ...input.head,
        ...(input.unsignedManifest ? { unsignedManifest: true } : {}),
      })}${auditAnchorLine(input.head)}`,
      { mode: 0o600 },
    );
    return ok(undefined);
  } catch {
    return err(internal('Could not append audit restore marker'));
  }
};

const preRestorePath = (dbPath: string, nowIso: string): string => `${dbPath}.pre-restore-${nowIso}`;

const isMissingPath = (cause: unknown): boolean => cause instanceof Error && 'code' in cause && cause.code === 'ENOENT';

const moveCurrentDataDirAside = async (dbPath: string, nowIso: string): Promise<string | null> => {
  const previousPath = preRestorePath(dbPath, nowIso);
  try {
    await rename(dbPath, previousPath);
    return previousPath;
  } catch (cause) {
    if (isMissingPath(cause)) return null;
    throw cause;
  }
};

const moveRestoredDataDir = async (
  dbPath: string,
  restoredPath: string,
  nowIso: string,
): Promise<Result<string | null, AppError>> => {
  let previousPath: string | null = null;
  try {
    previousPath = await moveCurrentDataDirAside(dbPath, nowIso);
    await rename(restoredPath, dbPath);
    await chmod(dbPath, privateDirectoryMode);
    return ok(previousPath);
  } catch {
    if (previousPath !== null) {
      await rename(previousPath, dbPath).catch(() => undefined);
    }
    return err(internal('Restore apply failed'));
  }
};

const rollBackRestoredDataDir = async (dbPath: string, restoredPath: string, previousPath: string | null): Promise<void> => {
  await rename(dbPath, restoredPath);
  if (previousPath !== null) await rename(previousPath, dbPath);
};

const insideDirectory = (directory: string, file: string): string | null => {
  const path = relative(directory, resolve(file));
  return path.length === 0 || path.startsWith('..') || isAbsolute(path) ? null : path;
};

const isEmptyBackupVolume = async (directory: string, backupDir: string): Promise<Result<boolean, AppError>> => {
  const root = resolve(directory);
  if (insideDirectory(root, backupDir) === null) return err(validation('Backup directory must be inside the backup volume'));
  try {
    if (!(await lstat(root)).isDirectory()) return err(validation('Could not read the backup volume'));
    return ok((await readdir(root)).length === 0);
  } catch {
    return err(validation('Could not read the backup volume'));
  }
};

const removeHostLocalFiles = async (restoredPath: string, dbPath: string, setupCodeFile: string): Promise<void> => {
  await rm(serverLockPath(restoredPath), { force: true });
  const setupCode = insideDirectory(dbPath, setupCodeFile);
  if (setupCode !== null) await rm(join(restoredPath, setupCode), { force: true });
};

const restoredSecretsOf = async (secrets: Pick<DbHandle['repositories']['secrets'], 'list' | 'listPools'>): Promise<readonly RestoredSecret[]> => {
  const [pools, states] = await Promise.all([secrets.listPools(), secrets.list()]);
  const poolNames = new Map(pools.map((pool) => [pool.id, pool.name]));
  return states
    .map(({ secret }) => ({
      pool: poolNames.get(secret.poolId) ?? secret.poolId,
      name: secret.name,
      currentVersion: secret.currentVersion,
      revoked: secret.revokedAt !== null,
    }))
    .sort((left, right) => `${left.pool}/${left.name}`.localeCompare(`${right.pool}/${right.name}`));
};

const restoredSecretLabel = (secret: RestoredSecret): string =>
  `${secret.pool}/${secret.name} v${String(secret.currentVersion)}${secret.revoked ? ' (revoked)' : ''}`;

export const restoreSecretWarnings = (output: Pick<RestoreOutput, 'applied' | 'backupCreatedAt' | 'restoredSecrets'>): readonly string[] => [
  `warning: restored secrets (current version): ${output.restoredSecrets.length === 0 ? 'none' : output.restoredSecrets.map(restoredSecretLabel).join(', ')}`,
  `warning: secrets rotated or revoked after ${output.backupCreatedAt} ${output.applied ? 'are' : 'would be'} live again in this database: revoke them at the provider or run \`ztab secret revoke\``,
];

const restoredReleaseProfilesOf = async (releases: Pick<DbHandle['repositories']['releases'], 'listProfiles'>): Promise<readonly RestoredReleaseProfile[]> =>
  (await releases.listProfiles()).map((view) => ({
    name: view.profile.name,
    secret: `${view.secret.pool}/${view.secret.name}`,
    grants: view.grants
      .map((grant) => ({ credential: grant.credentialName, mode: grant.mode, leaseUntil: grant.leaseUntil }))
      .sort((left, right) => left.credential.localeCompare(right.credential)),
  }));

const restoredGrantLabel = (grant: RestoredReleaseGrant): string =>
  `${grant.credential} ${grant.mode}${grant.leaseUntil === null ? '' : ` (lease until ${grant.leaseUntil})`}`;

const restoredProfileLabel = (profile: RestoredReleaseProfile): string =>
  `${profile.name} (${profile.secret}): ${profile.grants.length === 0 ? 'no grants' : profile.grants.map(restoredGrantLabel).join(', ')}`;

export const restoreReleaseWarnings = (output: Pick<RestoreOutput, 'applied' | 'backupCreatedAt' | 'restoredReleaseProfiles'>): readonly string[] => [
  `warning: restored release profiles and grants: ${output.restoredReleaseProfiles.length === 0 ? 'none' : output.restoredReleaseProfiles.map(restoredProfileLabel).join('; ')}`,
  `warning: release grants removed, leases ended and profiles deleted after ${output.backupCreatedAt} ${output.applied ? 'are' : 'would be'} live again in this database: check them with \`ztab release profile list\`, then run \`ztab release ungrant\` or \`ztab release lease end\``,
];

export const restore = async (options: RestoreOptions = {}): Promise<Result<RestoreOutput | null, AppError>> => {
  const args = restoreArgs(options.argv ?? process.argv.slice(2));
  if (!args.ok) return args;
  const parsed = parseEnv(options.env ?? process.env);
  if (!parsed.success) return err(validation('Invalid server environment', parsed.error.issues));
  const env = parsed.data;
  if (env.ZTAB_DB_DRIVER !== 'pglite') return err(validation('Restore is supported only with ZTAB_DB_DRIVER=pglite; use pg_dump for Postgres'));
  if (env.ZTAB_AUDIT_ANCHOR_FILE === undefined) return err(validation('ZTAB_AUDIT_ANCHOR_FILE is unset'));
  const stopped = await assertServerLockNotLive(env.ZTAB_DB_PATH);
  if (!stopped.ok) return stopped;
  const backupDir = resolve(args.value.from);
  if (args.value.emptyRoot !== null) {
    const empty = await isEmptyBackupVolume(args.value.emptyRoot, backupDir);
    if (!empty.ok) return empty;
    if (empty.value) return ok(null);
  }
  const backup = await loadBackup(backupDir);
  if (!backup.ok) return backup;
  const keyMatches = verifyMasterKeyKid(env.ZTAB_MASTER_KEY, backup.value.manifest.masterKeyKid);
  if (!keyMatches.ok) return keyMatches;
  const manifestSignature = verifyManifestSignature(env.ZTAB_MASTER_KEY, backup.value, args.value.allowUnsigned);
  if (!manifestSignature.ok) return manifestSignature;
  const archive = await readVerifiedArchive(backup.value);
  if (!archive.ok) return archive;
  const backupCreatedAt = backup.value.manifest.createdAt;
  const resolvedDbPath = resolve(env.ZTAB_DB_PATH);
  await mkdir(dirname(resolvedDbPath), { recursive: true, mode: privateDirectoryMode });
  const restoreDir = await mkdtemp(join(dirname(resolvedDbPath), '.ztab-restore-'));
  await chmod(restoreDir, privateDirectoryMode);
  let restoredMoved = false;
  try {
    const restoreEnv = { ...env, ZTAB_DB_PATH: restoreDir };
    const db = await createDb(restoreEnv, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher, {
      pgliteLoadDataDir: blobFromBuffer(archive.value),
    });
    let restoredHead: AuditVerifyOutput;
    let forceRequired: boolean;
    let upgradedLegacyCiphertext: number;
    let restoredSecrets: readonly RestoredSecret[];
    let restoredReleaseProfiles: readonly RestoredReleaseProfile[];
    try {
      await db.migrate();
      const bound = await bindLegacyCiphertext(db.legacyCiphertext, args.value.upgradeLegacyCiphertext);
      if (!bound.ok) return bound;
      upgradedLegacyCiphertext = bound.value;
      const verified = await db.repositories.auditEvents.verifyChain();
      if (!verified.ok) return verified;
      const matchingHead = verifyRestoredHead(verified.value, backup.value.manifest.auditHead);
      if (!matchingHead.ok) return matchingHead;
      const anchors = await verifyAnchors(await readAuditAnchorFile(env.ZTAB_AUDIT_ANCHOR_FILE), matchingHead.value, (seq) =>
        db.repositories.auditEvents.findBySeq(seq),
      );
      if (!anchors.ok) return anchors;
      restoredHead = matchingHead.value;
      forceRequired = anchors.value.forceRequired;
      restoredSecrets = await restoredSecretsOf(db.repositories.secrets);
      restoredReleaseProfiles = await restoredReleaseProfilesOf(db.repositories.releases);
    } finally {
      await db.close();
    }
    if (forceRequired && !args.value.force) {
      return err(conflict('Backup predates anchored audit history; rerun restore with --force to record the rollback'));
    }
    if (!args.value.apply) {
      return ok({ backupDir, backupCreatedAt, applied: false, allowedUnsigned: args.value.allowUnsigned && backup.value.manifest.format === 'ztab-backup/1', forced: forceRequired, upgradedLegacyCiphertext, restoredHead, restoredSecrets, restoredReleaseProfiles, preRestoreDir: null });
    }
    const nowIso = options.nowIso?.() ?? new Date().toISOString();
    await removeHostLocalFiles(restoreDir, resolvedDbPath, env.ZTAB_OWNER_SETUP_CODE_FILE);
    const moved = await moveRestoredDataDir(resolvedDbPath, restoreDir, nowIso);
    if (!moved.ok) return moved;
    restoredMoved = true;
    if (forceRequired || (args.value.allowUnsigned && backup.value.manifest.format === 'ztab-backup/1')) {
      const marker = await appendRestoreMarker({
        anchorFile: env.ZTAB_AUDIT_ANCHOR_FILE,
        at: nowIso,
        backupDir,
        forceRequired,
        head: restoredHead,
        unsignedManifest: args.value.allowUnsigned && backup.value.manifest.format === 'ztab-backup/1',
      });
      if (!marker.ok) {
        await rollBackRestoredDataDir(resolvedDbPath, restoreDir, moved.value);
        restoredMoved = false;
        return marker;
      }
    }
    return ok({ backupDir, backupCreatedAt, applied: true, allowedUnsigned: args.value.allowUnsigned && backup.value.manifest.format === 'ztab-backup/1', forced: forceRequired, upgradedLegacyCiphertext, restoredHead, restoredSecrets, restoredReleaseProfiles, preRestoreDir: moved.value });
  } catch (cause) {
    if (cause instanceof Error) return err(internal(cause.message));
    return err(internal('Restore failed'));
  } finally {
    if (!restoredMoved) await rm(restoreDir, { recursive: true, force: true });
  }
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await restore();
  if (result.ok) {
    if (result.value === null) {
      process.stdout.write('Restore skipped: empty backup volume\n');
      process.exit(0);
    }
    const applied = result.value.applied ? `applied; previous data dir ${result.value.preRestoreDir ?? ''}` : 'verified';
    if (result.value.allowedUnsigned) {
      process.stderr.write('warning: restored an unsigned ztab-backup/1 manifest allowed by --allow-unsigned\n');
    }
    if (result.value.upgradedLegacyCiphertext > 0) {
      process.stdout.write(`Legacy encrypted payloads upgraded: ${String(result.value.upgradedLegacyCiphertext)}\n`);
    }
    process.stdout.write(`Restore ${applied}: seq=${String(result.value.restoredHead.seq)} hash=${result.value.restoredHead.hash}\n`);
    for (const line of [...restoreSecretWarnings(result.value), ...restoreReleaseWarnings(result.value)]) process.stderr.write(`${line}\n`);
    process.exit(0);
  }
  process.stderr.write(`error(${result.error.code}): ${result.error.message}\n`);
  process.exit(EXIT_CODE_BY_ERROR_CODE[result.error.code]);
}
