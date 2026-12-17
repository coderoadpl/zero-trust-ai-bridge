import { closeSync, constants, fstatSync, fsyncSync, openSync, readSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { lstat, mkdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';

import { v7MailboxSnapshotSchema, type V7MailboxSnapshot } from '#core/contract/v7-mailbox.ts';
import { parseV7Wire, v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import type { V7MailboxPersistence } from '#core/server/v7-mailbox.ts';

export const v7MailboxDirectory = 'mailbox';
export class V7MailboxStateError extends Error {
  readonly code = 'validation';

  constructor() {
    super('Invalid v7 mailbox metadata; re-enroll with fresh state');
  }
}

const missing = (error: unknown) => error instanceof Error && 'code' in error && error.code === 'ENOENT';
const readSnapshot = (file: string) => {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if (missing(error)) return undefined;
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > v7MaxWireBytes) throw new V7MailboxStateError();
    const buffer = Buffer.alloc(v7MaxWireBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = readSync(fd, buffer, length, buffer.length - length, length);
      if (read === 0) break;
      length += read;
    }
    const result = parseV7Wire(v7MailboxSnapshotSchema, buffer.subarray(0, length));
    if (!result.ok) throw new V7MailboxStateError();
    return result.value;
  } finally {
    closeSync(fd);
  }
};

const writeSnapshot = (directory: string, file: string, temp: string, snapshot: V7MailboxSnapshot) => {
  const fd = openSync(temp, 'wx', 0o600);
  let renamed = false;
  try {
    try {
      writeFileSync(fd, v7CanonicalBytes(snapshot));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, file);
    renamed = true;
    syncDirectory(directory);
  } finally {
    if (!renamed) unlinkSync(temp);
  }
};

const syncDirectory = (directory: string) => {
  const scope = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(scope); } finally { closeSync(scope); }
};

export const openV7MailboxPersistence = async (volume: string): Promise<V7MailboxPersistence> => {
  const directory = join(volume, v7MailboxDirectory);
  let exists = await lstat(directory).catch((error: unknown) => {
    if (missing(error)) return undefined;
    throw error;
  });
  if (!exists) {
    await mkdir(directory, { mode: 0o700 });
    syncDirectory(volume);
    exists = await lstat(directory);
  }
  if (!exists.isDirectory() || (exists.mode & 0o077) !== 0) throw new Error('Invalid v7 mailbox directory');
  const file = join(directory, 'metadata.json');
  const temp = join(directory, 'pending');
  await unlink(temp).catch((error: unknown) => { if (!missing(error)) throw error; });
  return { snapshot: readSnapshot(file), save: (snapshot) => { writeSnapshot(directory, file, temp, snapshot); } };
};
