import { randomUUID } from 'node:crypto';
import { constants, lstatSync, type BigIntStats } from 'node:fs';
import { link, lstat, mkdir, open, realpath, rename, unlink, type FileHandle } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import type { z } from 'zod';

import { v7SeatFile } from '#core/contract/v7-seat.ts';
import { parseV7Wire, v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid, conflict, validation, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { acquireV7ProcessLock } from './v7-process-lock.ts';

export const isV7FileError = (error: unknown, code: string) => error instanceof Error && 'code' in error && error.code === code;

export const readV7File = async <T>(file: string, schema: z.ZodType<T>): Promise<Result<T | undefined, AppError>> => {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch((error: unknown) => {
    if (isV7FileError(error, 'ENOENT')) return undefined;
    throw error;
  });
  if (!handle) return ok(undefined);
  const buffer = Buffer.alloc(v7MaxWireBytes + 1);
  let length = 0;
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > v7MaxWireBytes) return err(validation('Invalid local v7 file'));
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    return parseV7Wire(schema, buffer.subarray(0, length));
  } finally {
    buffer.fill(0);
    await handle.close();
  }
};

export const requireV7File = async <T>(file: string, schema: z.ZodType<T>): Promise<Result<T, AppError>> => {
  const parsed = await readV7File(file, schema);
  if (!parsed.ok) return parsed;
  return parsed.value === undefined ? err(validation('Missing local v7 file')) : ok(parsed.value);
};

export const v7ApprovalStateInvalid = () => err(approvalInvalid('Invalid local v7 approval state; re-enroll with fresh state', 're-enroll'));
export const v7DirectoryInvalid = () => err(validation('Expected private local v7 directory'));

const inspectV7Bytes = async <T>(file: string, maximum: number, privateInput: boolean,
  inspect: (bytes: Uint8Array, handle: FileHandle, stat: BigIntStats) => T | Promise<T>): Promise<Result<T, AppError>> => {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const buffer = Buffer.alloc(maximum + 1);
  try {
    const stat = await handle.stat({ bigint: true });
    if (!stat.isFile() || stat.size > maximum || (privateInput && (stat.mode & 0o077n) !== 0n)) {
      return err(validation('Invalid local v7 input'));
    }
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length === 0 || length > maximum) return err(validation('Invalid local v7 input'));
    return ok(await inspect(buffer.subarray(0, length), handle, stat));
  } finally {
    buffer.fill(0);
    await handle.close();
  }
};

export const readV7Bytes = (file: string, maximum: number, privateInput = false) =>
  inspectV7Bytes(file, maximum, privateInput, (bytes) => Uint8Array.from(bytes));

export const writeV7BytesExclusive = async (file: string, bytes: Uint8Array) => {
  const handle = await open(file, 'wx', 0o600);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await syncV7Directory(dirname(file));
};

export const syncV7Directory = async (directory: string) => {
  const handle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
};

export type V7IssueGate = <T>(issue: () => T, precondition?: V7PublishedOutput) => Promise<Result<T, AppError>>;

const outputConflict = () => err(conflict('Local v7 output already exists', 'output-collision'));
const outputChanged = () => err(conflict('Local v7 output changed before confirmation'));
const sameOutputData = (checked: BigIntStats, current: BigIntStats) => current.isFile() &&
  checked.dev === current.dev && checked.ino === current.ino && checked.size === current.size && checked.mtimeNs === current.mtimeNs;
const removedOutput = (failure: unknown) => isV7FileError(failure, 'ENOENT') || isV7FileError(failure, 'ENOTDIR') || isV7FileError(failure, 'ELOOP');

class PublishedOutput {
  readonly #file: string;
  readonly #checked: BigIntStats;

  constructor(file: string, checked: BigIntStats) {
    this.#file = file;
    this.#checked = checked;
  }

  static readonly confirm = (output: PublishedOutput) => {
    if (!(#file in output)) return outputChanged();
    const file = output.#file;
    const checked = output.#checked;
    try {
      const current = lstatSync(file, { bigint: true });
      return sameOutputData(checked, current) && checked.ctimeNs === current.ctimeNs ? ok(true) : outputChanged();
    } catch (failure) {
      if (removedOutput(failure)) return outputChanged();
      throw failure;
    }
  };
}

export type V7PublishedOutput = PublishedOutput;
export const confirmV7PublishedOutput = PublishedOutput.confirm;
const ungated: V7IssueGate = (issue) => Promise.resolve(ok(issue()));

export const publishV7Bytes = async (file: string, bytes: Uint8Array, gate = ungated, equivalent: (candidate: Uint8Array) => boolean = () => false) => {
  const directory = dirname(file);
  const temp = join(directory, `.pending-${randomUUID()}`);
  const handle = await open(temp, 'wx', 0o600);
  let staged: BigIntStats | undefined;
  let removed = false;
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
      if (gate !== ungated) staged = await handle.stat({ bigint: true });
    } finally {
      await handle.close();
    }
    const issued = await gate(() => link(temp, file).then(() => undefined, (error: unknown) => ({ error })));
    if (!issued.ok) return issued;
    const rejected = await issued.value;
    if (rejected && !isV7FileError(rejected.error, 'EEXIST')) throw rejected.error;
    if (gate === ungated && !rejected) {
      await syncV7Directory(directory);
      return ok(true);
    }
    if (staged && !rejected) {
      await unlink(temp);
      removed = true;
    }
    const expected = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const inspected = await inspectV7Bytes(file, Math.max(bytes.length, v7MaxWireBytes), true, async (candidate, existingHandle: FileHandle, checked) => {
      if (!expected.equals(candidate) && !(rejected && equivalent(candidate))) return rejected ? outputConflict() : outputChanged();
      if (gate === ungated) {
        await syncV7Directory(directory);
        return ok(true);
      }
      if (!rejected && (!staged || !sameOutputData(staged, checked))) return outputChanged();
      if (rejected) await existingHandle.sync();
      await syncV7Directory(directory);
      const proof = new PublishedOutput(file, checked);
      const confirmed = confirmV7PublishedOutput(proof);
      return confirmed.ok ? ok(proof) : confirmed;
    }).catch((failure: unknown) => {
      if (!rejected && removedOutput(failure)) return outputChanged();
      if (isV7FileError(failure, 'ELOOP')) return outputConflict();
      if (gate !== ungated && removedOutput(failure)) return outputChanged();
      throw failure;
    });
    if (inspected.ok) return inspected.value;
    return inspected.error.code === 'validation' ? (rejected ? outputConflict() : outputChanged()) : inspected;
  } finally {
    if (!removed) await unlink(temp);
  }
};

export const isV7IrregularFile = (file: string) => lstat(file).then((info) => !info.isFile(), () => false);

export const v7PathExists = async (path: string) => {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (isV7FileError(error, 'ENOENT') || isV7FileError(error, 'ENOTDIR')) return false;
    throw error;
  }
};

export const createV7Directory = async (dir: string) => {
  await mkdir(dir, { mode: 0o700 });
  await syncV7Directory(dirname(dir));
};

const checkV7ReplacementBytes = async (handle: FileHandle, expected: Uint8Array) => {
  const before = await handle.stat({ bigint: true });
  if (!before.isFile() || before.size !== BigInt(expected.byteLength)) return undefined;
  const candidate = Buffer.alloc(expected.byteLength);
  try {
    let offset = 0;
    while (offset < candidate.length) {
      const { bytesRead } = await handle.read(candidate, offset, candidate.length - offset, offset);
      if (bytesRead === 0) return undefined;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    return sameOutputData(before, after) && before.ctimeNs === after.ctimeNs && candidate.equals(expected) ? after : undefined;
  } finally { candidate.fill(0); }
};

const confirmV7Replacement = async (path: string, handle: FileHandle, staged: BigIntStats, expected: Uint8Array) => {
  const checked = await checkV7ReplacementBytes(handle, expected);
  if (!checked || !sameOutputData(staged, checked)) return outputChanged();
  const output = new PublishedOutput(path, checked);
  const confirmed = confirmV7PublishedOutput(output);
  return confirmed.ok ? ok(output) : confirmed;
};
const replaceV7Record = async (directory: string, name: string, bytes: Uint8Array,
  compare: () => Promise<Result<true, AppError>>, admit: () => Result<true, AppError>, gate: V7IssueGate, retain: boolean) => {
  const temp = join(directory, `.pending-${randomUUID()}`);
  const path = join(directory, name);
  const handle = await open(temp, retain ? 'wx+' : 'wx', 0o600);
  let openHandle = true;
  try {
    await handle.writeFile(bytes);
    await handle.sync();
    const staged = retain ? await checkV7ReplacementBytes(handle, bytes) : undefined;
    if (retain && !staged) return outputChanged();
    if (!retain) {
      openHandle = false;
      await handle.close();
    }
    const latest = await compare();
    if (!latest.ok) return latest;
    const issued = await gate(() => {
      const admitted = admit();
      if (!admitted.ok) return admitted;
      return ok(rename(temp, path));
    }, staged && new PublishedOutput(temp, staged));
    if (!issued.ok) return issued;
    if (!issued.value.ok) return issued.value;
    await issued.value.value;
    await syncV7Directory(directory);
    return staged ? await confirmV7Replacement(path, handle, staged, bytes) : ok(undefined);
  } finally {
    try {
      if (openHandle) await handle.close();
    } finally {
      await unlink(temp).catch((error: unknown) => {
        if (!isV7FileError(error, 'ENOENT')) throw error;
      });
    }
  }
};

export const replaceV7Bytes = async (directory: string, name: string, bytes: Uint8Array,
  compare: () => Promise<Result<true, AppError>>, admit: () => Result<true, AppError> = () => ok(true), gate: V7IssueGate = ungated) => {
  const replaced = await replaceV7Record(directory, name, bytes, compare, admit, gate, false);
  return replaced.ok ? ok(true) : replaced;
};

export const writeV7ProofFile = async (directory: string, proof: unknown, gate: V7IssueGate) => {
  const bytes = v7CanonicalBytes(proof);
  try {
    const replaced = await replaceV7Record(directory, 'proof.json', bytes, () => Promise.resolve(ok(true)), () => ok(true), gate, true);
    if (!replaced.ok) return replaced;
    return replaced.value ? ok(replaced.value) : outputChanged();
  } finally {
    bytes.fill(0);
  }
};

export const writeV7File = async (directory: string, name: string, data: unknown, gate?: V7IssueGate) => {
  const bytes = v7CanonicalBytes(data);
  try {
    return await replaceV7Bytes(directory, name, bytes, () => Promise.resolve(ok(true)), undefined, gate);
  } finally {
    bytes.fill(0);
  }
};

export type V7HeldDirectory = string & { readonly v7HeldLock: true };
export type V7UnheldDirectory<D extends string> = D & ([D] extends [V7HeldDirectory] ? never : unknown);
const isHeldV7Directory = (directory: string): directory is V7HeldDirectory => directory.length > 0;

export const withV7Lock = async <T, D extends string = string>(directory: V7UnheldDirectory<D>, task: (checked: V7HeldDirectory) => Promise<Result<T, AppError>>,
  seat = false): Promise<Result<T, AppError>> => {
  const refuse = () => seat ? v7ApprovalStateInvalid() : v7DirectoryInvalid();
  const checked = resolve(directory);
  const info = await lstat(checked).catch((error: unknown) => {
    if (seat && (isV7FileError(error, 'ENOENT') || isV7FileError(error, 'ELOOP') || isV7FileError(error, 'ENOTDIR'))) return undefined;
    throw error;
  });
  if (!info?.isDirectory() || (info.mode & 0o077) !== 0 || !isHeldV7Directory(checked)) return refuse();
  const acquired = await acquireV7ProcessLock(checked);
  if (!acquired.ok) return acquired;
  try {
    return await task(checked);
  } finally {
    await acquired.value.release();
  }
};

const reservedName = (name: string) => name.startsWith('.') || name.startsWith('static-') || [v7SeatFile, 'device.json', 'head.json',
  'agent-approval-status.json', 'proposal.json', 'proof.json', 'fixture-peer.json'].includes(name);

export const seatDestination = async (directory: string, output: string, kind: 'exchange' | 'archive') => {
  const path = resolve(output);
  const name = basename(path);
  if (reservedName(name) || (kind === 'archive' && /^(intent|decision|challenge|receipt|review)([-.]|$)/u.test(name))) {
    return err(validation('Reserved local v7 output name'));
  }
  const seat = await realpath(directory);
  const parent = await realpath(dirname(path));
  const distance = relative(seat, parent);
  if (kind === 'archive' && !isAbsolute(distance) && distance !== '..' && !distance.startsWith(`..${sep}`)) {
    return err(conflict('Local v7 archive must be outside the seat'));
  }
  const destination = join(parent, name);
  if (destination.length > 4096) return err(validation('Local v7 output path too long'));
  const stat = await lstat(destination).catch((error: unknown) => {
    if (isV7FileError(error, 'ENOENT')) return undefined;
    throw error;
  });
  if (stat) {
    const source = await lstat(join(seat, v7SeatFile));
    if (stat.dev === source.dev && stat.ino === source.ino) return err(conflict('Local v7 output aliases the seat record'));
  }
  return ok(destination);
};
