import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, readlink, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { acquireV7ProcessLock, type V7ForeignHolderProbe } from './v7-process-lock.ts';

vi.mock('node:fs/promises', { spy: true });

const withVolume = async (test: (directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-process-lock-'));
  try { await test(directory); } finally {
    vi.mocked(readFile).mockReset();
    vi.mocked(readlink).mockReset();
    vi.restoreAllMocks();
    await rm(directory, { force: true, recursive: true });
  }
};
const bootId = () => readFile('/proc/sys/kernel/random/boot_id', 'utf8');
const ownNamespace = async () => (await readlink('/proc/self/ns/pid')).slice(5, -1);
const foreignNamespace = async () => (await ownNamespace()) === '1' ? '2' : '1';
const addMarker = async (directory: string, pid: number, boot?: string, namespace?: string, start = '0') => {
  const bootIdValue: string = boot ?? (await bootId()).trim();
  const marker = `.v7-lock-${bootIdValue}.${namespace ?? await ownNamespace()}.${pid}.${start}.${randomUUID()}`;
  await mkdir(join(directory, marker));
  return marker;
};

const acquire = async (directory: string, foreignHolderLive?: V7ForeignHolderProbe) => {
  const result = await acquireV7ProcessLock(directory, foreignHolderLive);
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};

describe('v7 process lock evidence', () => {
  it('refuses a proc mount that does not describe this PID namespace or this running process', () => withVolume(async (directory) => {
    const scope = await readlink('/proc/self/ns/pid');
    vi.mocked(readlink).mockResolvedValueOnce(scope).mockResolvedValueOnce('0');
    expect(await acquireV7ProcessLock(directory)).toMatchObject({ error: { code: 'validation' } });
    const boot = await bootId();
    const dead = `${process.pid} (old node) Z ${'0 '.repeat(19)}`;
    vi.mocked(readFile).mockResolvedValueOnce(boot).mockResolvedValueOnce(dead);
    await expect(acquireV7ProcessLock(directory)).rejects.toThrow('Local v7 process identity unavailable');
    expect(await readdir(directory)).toEqual([]);
  }));

  it.each(['visible', 'forbidden', 'unreadable'] as const)('does not collect a marker with %s ownership', (state) => withVolume(async (directory) => {
    const marker = await addMarker(directory, 99_999_999);
    const boot = await bootId();
    const running = await readFile(`/proc/${process.pid}/stat`, 'utf8');
    vi.mocked(readFile).mockResolvedValueOnce(boot).mockResolvedValueOnce(running)
      .mockRejectedValueOnce(Object.assign(new Error('proc unavailable'), { code: state === 'unreadable' ? 'EACCES' : 'ENOENT' }));
    const probe = vi.spyOn(process, 'kill');
    if (state === 'visible') probe.mockReturnValueOnce(true);
    if (state === 'forbidden') probe.mockImplementationOnce(() => { throw Object.assign(new Error('not permitted'), { code: 'EPERM' }); });
    await expect(acquireV7ProcessLock(directory)).rejects.toThrow(state === 'visible' ? 'identity is ambiguous' : state === 'forbidden' ? 'not permitted' : 'proc unavailable');
    expect(probe).toHaveBeenCalledTimes(state === 'unreadable' ? 0 : 1);
    expect(await readdir(directory)).toEqual([marker]);
  }));

  it('collects stale markers from a proven old boot or a reused PID and never swallows a cleanup failure', () => withVolume(async (directory) => {
    await addMarker(directory, process.pid, randomUUID());
    await addMarker(directory, process.pid);
    const lease = await acquire(directory);
    const markers = await readdir(directory);
    expect(markers).toHaveLength(1);
    const [active] = markers;
    if (!active) throw new Error('Missing fixture marker');
    const unexpected = join(directory, active, 'unexpected');
    await writeFile(unexpected, 'taken');
    await expect(lease.release()).rejects.toMatchObject({ code: 'ENOTEMPTY' });
    await rm(unexpected);
    await lease.release();
    await lease.release();
    expect(await readdir(directory)).toEqual([]);
  }));

  it('never collects a same-boot marker from another PID namespace without a lease probe', () => withVolume(async (directory) => {
    const marker = await addMarker(directory, 1, undefined, await foreignNamespace());
    expect(await acquireV7ProcessLock(directory)).toMatchObject({ error: { code: 'conflict' } });
    expect(await readdir(directory)).toEqual([marker]);
  }));

  it('lets the lease probe decide a PID 1 marker left by another PID namespace on this boot', () => withVolume(async (directory) => {
    const marker = await addMarker(directory, 1, undefined, await foreignNamespace(), '42');
    const live = vi.fn<V7ForeignHolderProbe>().mockResolvedValueOnce(true).mockResolvedValueOnce(false);
    expect(await acquireV7ProcessLock(directory, live)).toMatchObject({ error: { code: 'conflict' } });
    expect(await readdir(directory)).toEqual([marker]);
    const lease = await acquire(directory, live);
    expect(live.mock.calls).toEqual([[marker], [marker]]);
    expect(await readdir(directory)).toEqual([lease.marker]);
    await lease.release();
    expect(await readdir(directory)).toEqual([]);
  }));

  it('keeps a foreign marker and its own intent clean when the lease probe fails', () => withVolume(async (directory) => {
    const marker = await addMarker(directory, 7, undefined, await foreignNamespace());
    await expect(acquireV7ProcessLock(directory, () => Promise.reject(new Error('lease unreadable')))).rejects.toThrow('lease unreadable');
    expect(await readdir(directory)).toEqual([marker]);
  }));

  it('consults the lease probe only for foreign PID namespaces on this boot', () => withVolume(async (directory) => {
    await addMarker(directory, 1, randomUUID(), await foreignNamespace());
    await addMarker(directory, 1, undefined, undefined, '1');
    const live = vi.fn<V7ForeignHolderProbe>().mockResolvedValue(true);
    const lease = await acquire(directory, live);
    expect(live).not.toHaveBeenCalled();
    expect(await readdir(directory)).toEqual([lease.marker]);
    await lease.release();
  }));

  it('lets only one of two overlapping contenders in the same PID namespace hold the directory', () => withVolume(async (directory) => {
    const first = await acquire(directory);
    expect(await acquireV7ProcessLock(directory, () => Promise.resolve(false))).toMatchObject({ error: { code: 'conflict' } });
    expect(await readdir(directory)).toEqual([first.marker]);
    await first.release();
    const second = await acquire(directory);
    await second.release();
  }));
});
