import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { latestBackupDirectory, readBackupDirectory } from './backup-dir.js';
import { openBackup, parseEnvelopeKey, Prod1Failure, sealBackup, sha256Hex, type BackupFile } from './envelope.js';
import { loadShippingConfig, objectNameFor, offNodeTarget } from './off-node-target.js';

export interface ShipResult {
  snapshotId: string;
  object: string;
  sha256: string;
  bytes: number;
  auditHead: { seq: number; hash: string };
  put: 'created' | 'already-present';
  readback: 'verified';
}

interface ShipArgs {
  backupRoot: string | null;
  backupDir: string | null;
  config: string;
}

const parseArgs = (argv: readonly string[]): ShipArgs => {
  const args: { backupRoot: string | null; backupDir: string | null; config: string | null } = { backupRoot: null, backupDir: null, config: null };
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === '--') continue;
    if (value === undefined || value.startsWith('--')) throw new Prod1Failure(`${String(flag)} requires a value`);
    if (flag === '--backup-root') args.backupRoot = value;
    else if (flag === '--backup-dir') args.backupDir = value;
    else if (flag === '--config') args.config = value;
    else throw new Prod1Failure(`Unknown option ${String(flag)}`);
    index += 1;
  }
  if (args.config === null) throw new Prod1Failure('--config is required');
  if ((args.backupRoot === null) === (args.backupDir === null)) throw new Prod1Failure('Pass exactly one of --backup-root or --backup-dir');
  return { backupRoot: args.backupRoot, backupDir: args.backupDir, config: args.config };
};

const fileDigests = (files: readonly BackupFile[]): string =>
  files
    .map((file) => `${file.name}:${sha256Hex(file.data)}`)
    .sort()
    .join('\n');

const sameFiles = (left: readonly BackupFile[], right: readonly BackupFile[]): boolean => fileDigests(left) === fileDigests(right);

export const shipBackup = async (argv: readonly string[], fetcher: typeof fetch = fetch): Promise<ShipResult> => {
  const args = parseArgs(argv);
  const config = await loadShippingConfig(args.config);
  const key = parseEnvelopeKey(await readFile(config.keyFile, 'utf8'));
  const directory = args.backupDir === null ? await latestBackupDirectory(resolve(args.backupRoot ?? '')) : resolve(args.backupDir);
  const backup = await readBackupDirectory(directory);
  const envelope = sealBackup(backup.snapshotId, backup.files, key);
  const object = objectNameFor(backup.snapshotId);
  const target = offNodeTarget(config, fetcher);
  const put = await target.put(object, envelope);
  const stored = await target.get(object);
  if (put === 'created' && sha256Hex(stored) !== sha256Hex(envelope)) throw new Prod1Failure('Off-node readback does not match the shipped envelope');
  if (put === 'already-present' && !sameFiles(openBackup(stored, key).files, backup.files)) {
    throw new Prod1Failure('A different backup already exists under this object name');
  }
  return {
    snapshotId: backup.snapshotId,
    object,
    sha256: sha256Hex(stored),
    bytes: stored.length,
    auditHead: backup.manifest.auditHead,
    put,
    readback: 'verified',
  };
};

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.stdout.write(`${JSON.stringify(await shipBackup(process.argv.slice(2)))}\n`);
  } catch (cause) {
    process.stderr.write(`off-node backup failed: ${cause instanceof Prod1Failure ? cause.message : 'unexpected error'}\n`);
    process.exitCode = 1;
  }
}
