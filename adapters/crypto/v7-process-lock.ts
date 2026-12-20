import { randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, readlink, rmdir } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { conflict, validation } from '#core/domain/errors.ts';
import { err, ok } from '#core/domain/result.ts';

const isErrorCode = (error: unknown, code: string) => error instanceof Error && 'code' in error && error.code === code;

const lockPrefix = '.v7-lock-';
export const isV7ProcessLockMarker = (name: string) => name.startsWith(lockPrefix);
const lockName = z.templateLiteral([lockPrefix, z.uuid(), '.', z.string().regex(/^[0-9]+$/u), '.',
  z.string().regex(/^[1-9][0-9]*$/u), '.', z.string().regex(/^[0-9]+$/u), '.', z.uuid()]);

const removeIntent = (marker: string) => rmdir(marker).catch((error: unknown) => {
  if (!isErrorCode(error, 'ENOENT')) throw error;
});

const processStart = async (pid: string) => {
  const stat = await readFile(`/proc/${pid}/stat`, 'utf8').catch((error: unknown) => {
    if (isErrorCode(error, 'ENOENT') || isErrorCode(error, 'ESRCH')) return undefined;
    throw error;
  });
  if (stat === undefined) {
    try {
      process.kill(Number(pid), 0);
    } catch (error) {
      if (isErrorCode(error, 'ESRCH')) return undefined;
      throw error;
    }
    throw new Error('Local v7 process identity is ambiguous');
  }
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
  const state = z.string().length(1).parse(fields[0]);
  const start = z.string().regex(/^[0-9]+$/u).parse(fields[19]);
  return state === 'Z' || state === 'X' ? undefined : start;
};

const processScope = async () => ({
  boot: z.uuid().parse((await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim()),
  namespace: z.string().regex(/^pid:\[[0-9]+\]$/u).parse(await readlink('/proc/self/ns/pid')).slice(5, -1),
});

export type V7ForeignHolderProbe = (marker: string) => Promise<boolean>;

const hasOtherIntent = async (directory: string, local: string, scope: Awaited<ReturnType<typeof processScope>>,
  foreignHolderLive: V7ForeignHolderProbe | undefined) => {
  for (const name of await readdir(directory)) {
    if (name === local || !isV7ProcessLockMarker(name)) continue;
    const parsed = lockName.safeParse(name);
    if (!parsed.success) return true;
    const [boot, namespace, pid, start] = parsed.data.slice(lockPrefix.length).split('.');
    if (boot === scope.boot) {
      if (!pid) return true;
      if (namespace !== scope.namespace) {
        if (!foreignHolderLive || await foreignHolderLive(name)) return true;
      } else if (await processStart(pid) === start) return true;
    }
    await removeIntent(join(directory, name));
  }
  return false;
};

export const acquireV7ProcessLock = async (directory: string, foreignHolderLive?: V7ForeignHolderProbe) => {
  const scope = await processScope();
  const pid = String(process.pid);
  if (await readlink('/proc/self') !== pid) return err(validation('Expected local v7 PID namespace'));
  const start = await processStart(pid);
  if (!start) throw new Error('Local v7 process identity unavailable');
  const name = lockName.parse(`${lockPrefix}${scope.boot}.${scope.namespace}.${pid}.${start}.${randomUUID()}`);
  const marker = join(directory, name);
  // why: publish before scanning so overlapping contenders cannot both miss one another.
  await mkdir(marker, { mode: 0o700 });
  const release = () => removeIntent(marker);
  try {
    if (!await hasOtherIntent(directory, name, scope, foreignHolderLive)) return ok({ marker: name, release });
  } catch (error) {
    await release();
    throw error;
  }
  await release();
  return err(conflict('Local v7 directory is locked'));
};
