import { mkdir, open, unlink, type FileHandle } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

import { appError, err, ok, validation, type AppError, type Result } from '#core/domain/index.js';

export interface ReservedTokenFile {
  path: string;
  file: FileHandle;
}

const errorCode = (cause: unknown): string => (cause instanceof Error && 'code' in cause && typeof cause.code === 'string' ? cause.code : 'unknown');

export const abandonTokenFile = async (reserved: ReservedTokenFile): Promise<void> => {
  await reserved.file.close().catch(() => {});
  await unlink(reserved.path).catch(() => {});
};

export const reserveTokenFile = async (path: string): Promise<Result<ReservedTokenFile, AppError>> => {
  const absolute = resolve(path);
  const unwritable = (cause: unknown): AppError =>
    validation('The --token-out file cannot be created; no credential was issued', { reason: 'token_out_unwritable', path: absolute, code: errorCode(cause) });
  try {
    await mkdir(dirname(absolute), { recursive: true, mode: 0o700 });
  } catch (cause) {
    return err(unwritable(cause));
  }
  let file: FileHandle;
  try {
    file = await open(absolute, 'wx', 0o600);
  } catch (cause) {
    return errorCode(cause) === 'EEXIST'
      ? err(appError('conflict', 'The --token-out path already exists; no credential was issued', { reason: 'token_out_exists', path: absolute, remedy: 'choose a new --token-out path' }))
      : err(unwritable(cause));
  }
  const reserved = { path: absolute, file };
  try {
    await file.chmod(0o600);
  } catch (cause) {
    await abandonTokenFile(reserved);
    return err(validation('The --token-out file cannot be made private; no credential was issued', { reason: 'token_out_unwritable', path: absolute, code: errorCode(cause) }));
  }
  return ok(reserved);
};

export const writeTokenFile = async (reserved: ReservedTokenFile, token: string, credentialId: string): Promise<Result<void, AppError>> => {
  try {
    await reserved.file.writeFile(`${token}\n`);
    await reserved.file.close();
    return ok(undefined);
  } catch {
    await abandonTokenFile(reserved);
    return err(
      appError('internal', 'The credential was issued but its token could not be written; revoke it and issue another', {
        reason: 'token_out_write_failed',
        path: reserved.path,
        credentialId,
        remedy: `ztab cred revoke ${credentialId}`,
      }),
    );
  }
};
