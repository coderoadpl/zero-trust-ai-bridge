import { constants } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';

import { z } from 'zod';

import { v7TrialHostExcluding } from './v7-trial-manifest.ts';

const path = z.string().refine((value) => isAbsolute(value) && resolve(value) === value && value !== '/');
const origin = z.url().refine((value) => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' && url.origin === value && url.username === '' && url.password === '' && url.search === '' && url.hash === '';
});
export const a1ProbeEnvironment = z.object({ ZTAB_A1_ORIGIN: origin, ZTAB_A1_CLIENT_DIR: path });
const account = z.string().regex(/^[a-z_][a-z0-9_-]*$/u);
export const a1TrialConfig = (legacyHost: unknown) => {
  const host = v7TrialHostExcluding(legacyHost);
  return z.strictObject({ format: z.literal(7), updater: account, administrator: account, executor: account,
    host, fixtureHost: host, tokenFile: path, node: path, ownerBundle: path, deviceBundle: path, executorStep: path,
    ownerCustody: path, executorCustody: path, intentFile: path });
};

export const runA1Rehearsal = async (mode: 'baseline' | 'update-and-verify', work: {
  verifyResources: () => Promise<void>; baseline: () => Promise<void>; update: () => Promise<void>;
  updated: () => Promise<void>; relayRoutes: () => Promise<void>; signing: () => Promise<void>;
}) => {
  await work.verifyResources();
  await work.baseline();
  if (mode === 'baseline') return;
  await work.update();
  await work.verifyResources();
  await work.updated();
  await work.relayRoutes();
  await work.signing();
};

export type A1FileCheck = [path: string, mode: number];
const ancestors = (path: string) => {
  const dirs: string[] = [];
  for (let folder = dirname(path); !dirs.includes(folder); folder = dirname(folder)) dirs.push(folder);
  return dirs;
};

export const verifyA1FileSeparation = async (options: {
  files: string[]; keys: { owner: string; executor: string }; updaterUid: number; administratorUid: number; executorUid: number;
  verifyAdmin: (checks: A1FileCheck[]) => Promise<void>; verifyExecutor: (checks: A1FileCheck[]) => Promise<void>;
  verifyUpdater: (checks: A1FileCheck[]) => Promise<void>;
}) => {
  const { files, keys, updaterUid, administratorUid, executorUid } = options;
  const resources = [...files, keys.owner, keys.executor];
  const directories = [...new Set(resources.flatMap(ancestors))];
  const codeDirectories = new Set(files.flatMap(ancestors));
  for (const dir of directories) {
    const entry = await lstat(dir);
    if (!entry.isDirectory() || entry.uid === updaterUid || (codeDirectories.has(dir) && (entry.uid !== 0 || (entry.mode & 0o022) !== 0))) throw new Error('an A1-writable path may replace v7 custody or code');
  }
  for (const file of resources) {
    const entry = await lstat(file);
    const owner = file === keys.owner ? administratorUid : file === keys.executor ? executorUid : 0;
    if (!entry.isFile() || entry.uid !== owner || (entry.mode & (owner === 0 ? 0o022 : 0o077)) !== 0) {
      throw new Error('a v7 resource is missing or not installed under its required owner and mode');
    }
  }
  const readable: A1FileCheck[] = files.map((file) => [file, constants.R_OK]);
  await options.verifyAdmin([...readable, [keys.owner, constants.R_OK]]);
  await options.verifyExecutor([...readable, [keys.executor, constants.R_OK]]);
  await options.verifyUpdater([...resources.concat(directories).map((file): A1FileCheck => [file, constants.W_OK]),
    [keys.owner, constants.R_OK], [keys.executor, constants.R_OK]]);
};

export const assertNoA1Signature = async (file: string) => {
  try { await lstat(file); } catch (error) {
    if (z.object({ code: z.literal('ENOENT') }).safeParse(error).success) return;
    throw error;
  }
  throw new Error('A1 signing unexpectedly produced output');
};
