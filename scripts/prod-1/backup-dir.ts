import { chmod, mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';

import { backupManifestSchema } from '#core/contract/index.js';

import { Prod1Failure, sha256Hex, type BackupFile } from './envelope.js';

type BackupManifest = ReturnType<typeof backupManifestSchema.parse>;

export interface LocalBackup {
  snapshotId: string;
  manifest: BackupManifest;
  files: BackupFile[];
}

const manifestFile = 'manifest.json';

const parseManifest = (data: Buffer): BackupManifest => {
  try {
    return backupManifestSchema.parse(JSON.parse(data.toString('utf8')));
  } catch {
    throw new Prod1Failure('Backup manifest is invalid');
  }
};

export const verifyBackupFiles = (snapshotId: string, files: readonly BackupFile[]): LocalBackup => {
  const byName = new Map(files.map((file) => [file.name, file.data]));
  const manifestData = byName.get(manifestFile);
  if (manifestData === undefined) throw new Prod1Failure('Backup has no manifest.json');
  const manifest = parseManifest(manifestData);
  const archive = byName.get(manifest.archiveFile);
  if (archive === undefined) throw new Prod1Failure('Backup archive is missing');
  if (archive.length !== manifest.archiveBytes || sha256Hex(archive) !== manifest.archiveSha256) {
    throw new Prod1Failure('Backup archive does not match the manifest');
  }
  const anchor = byName.get(manifest.anchorFile);
  if (manifest.anchorSha256 !== null && (anchor === undefined || sha256Hex(anchor) !== manifest.anchorSha256)) {
    throw new Prod1Failure('Backup anchor copy does not match the manifest');
  }
  const expected = new Set([manifestFile, manifest.archiveFile, ...(anchor === undefined ? [] : [manifest.anchorFile])]);
  if (files.length !== expected.size || !files.every((file) => expected.has(file.name))) {
    throw new Prod1Failure('Backup contains unexpected files');
  }
  return { snapshotId, manifest, files: [...files] };
};

export const readBackupDirectory = async (directory: string): Promise<LocalBackup> => {
  const entries = await readdir(directory, { withFileTypes: true });
  if (!entries.every((entry) => entry.isFile())) throw new Prod1Failure('Backup directory may contain regular files only');
  const files = await Promise.all(entries.map(async (entry) => ({ name: entry.name, data: await readFile(join(directory, entry.name)) })));
  return verifyBackupFiles(basename(directory), files);
};

export const latestBackupDirectory = async (root: string): Promise<string> => {
  const entries = (await readdir(root, { withFileTypes: true })).filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'));
  const dated = await Promise.all(
    entries.map(async (entry) => {
      try {
        const manifest = parseManifest(await readFile(join(root, entry.name, manifestFile)));
        return { directory: join(root, entry.name), at: Date.parse(manifest.createdAt) };
      } catch {
        return null;
      }
    }),
  );
  const newest = dated
    .filter((item) => item !== null)
    .sort((left, right) => right.at - left.at || right.directory.localeCompare(left.directory))[0];
  if (newest === undefined) throw new Prod1Failure('No backup with a readable manifest exists');
  return newest.directory;
};

export const writeBackupDirectory = async (directory: string, files: readonly BackupFile[]): Promise<void> => {
  await mkdir(directory, { recursive: false, mode: 0o700 });
  await chmod(directory, 0o700);
  for (const file of files) await writeFile(join(directory, file.name), file.data, { mode: 0o600, flag: 'wx' });
};
