import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, readlink, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { acquireV7ProcessLock } from './v7-process-lock.ts';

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
const addMarker = async (directory: string, pid: number, boot?: string) => {
  const bootIdValue: string = boot ?? (await bootId()).trim();
  const namespace = (await readlink('/proc/self/ns/pid')).slice(5, -1);
  const marker = `.v7-lock-${bootIdValue}.${namespace}.${pid}.0.${randomUUID()}`;
  await mkdir(join(directory, marker));
  return marker;
};

const acquire = async (directory: string) => {
  const result = await acquireV7ProcessLock(directory);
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
});
