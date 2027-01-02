import { afterEach, describe, expect, it, vi } from 'vitest';

import { conflict, err, ok, type AppError, type Result } from '#core/domain/index.js';

import { startBackupSweep, startProjectSweep } from './sweeper.js';

afterEach(() => {
  vi.useRealTimers();
});

const sweepDeps = (input: { clock: { nowIso: () => string }; ledgerRetentionDays: number }) => {
  const sweepExpired = vi.fn(() => Promise.resolve({ projects: 1, operations: 2 }));
  const sweepRetention = vi.fn(() => Promise.resolve({ records: 1, inputs: 1, preStates: 1, results: 1 }));
  const destroyExpiredVersions = vi.fn(() => Promise.resolve([]));
  return {
    sweepExpired,
    sweepRetention,
    destroyExpiredVersions,
    deps: {
      clock: input.clock,
      ids: { nextId: () => '00000000-0000-4000-8000-000000000099' },
      ledgerRetentionDays: input.ledgerRetentionDays,
      maintenance: {
        countEncryptedBlobs: () => Promise.reject(new Error('unused')),
        rotateEncryptedBlobs: () => Promise.reject(new Error('unused')),
        sweepRetention,
      },
      projects: { sweepExpired },
      secrets: { destroyExpiredVersions },
    },
  };
};

describe('startProjectSweep', () => {
  it('materialises expired projects on the configured interval until closed', () => {
    vi.useFakeTimers();
    const { deps, sweepExpired, sweepRetention } = sweepDeps({ clock: { nowIso: () => '2026-09-22T08:00:00.000Z' }, ledgerRetentionDays: 7 });
    const handle = startProjectSweep(deps, 5);

    vi.advanceTimersByTime(10_000);
    handle.close();
    vi.advanceTimersByTime(10_000);

    expect(sweepExpired).toHaveBeenCalledTimes(2);
    expect(sweepExpired).toHaveBeenCalledWith('2026-09-22T08:00:00.000Z');
    expect(sweepRetention).toHaveBeenCalledTimes(2);
    expect(sweepRetention).toHaveBeenCalledWith({
      purgeBeforeIso: '2026-09-15T08:00:00.000Z',
      purgedAt: '2026-09-22T08:00:00.000Z',
    });
  });

  it('destroys expired secret versions at boot and on every tick at the injected clock time', () => {
    vi.useFakeTimers();
    let now = '2026-11-13T08:00:00.000Z';
    const { deps, destroyExpiredVersions } = sweepDeps({ clock: { nowIso: () => now }, ledgerRetentionDays: 0 });
    const handle = startProjectSweep(deps, 3600);

    expect(destroyExpiredVersions).toHaveBeenCalledTimes(1);
    expect(destroyExpiredVersions).toHaveBeenLastCalledWith(expect.objectContaining({ nowIso: '2026-11-13T08:00:00.000Z' }));

    now = '2026-11-13T09:00:00.000Z';
    vi.advanceTimersByTime(3_599_000);
    expect(destroyExpiredVersions).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1_000);
    handle.close();

    expect(destroyExpiredVersions).toHaveBeenCalledTimes(2);
    expect(destroyExpiredVersions).toHaveBeenLastCalledWith(expect.objectContaining({ nowIso: '2026-11-13T09:00:00.000Z' }));
  });

  it('classifies sweep rejections without logging custom error names or messages', async () => {
    vi.useFakeTimers();
    const lines: string[] = [];
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      lines.push(String(chunk));
      return true;
    });
    const { deps, sweepExpired, sweepRetention, destroyExpiredVersions } = sweepDeps({
      clock: { nowIso: () => '2026-11-13T08:00:00.000Z' },
      ledgerRetentionDays: 7,
    });
    const marker = 'planted-sweep-failure-detail';
    const failure = new TypeError(`message: ${marker}`);
    failure.name = `name: ${marker}`;
    destroyExpiredVersions.mockRejectedValue(failure);
    sweepExpired.mockRejectedValue(failure);
    sweepRetention.mockRejectedValue('not-an-error');
    try {
      const handle = startProjectSweep(deps, 1);
      vi.advanceTimersByTime(1_000);
      handle.close();
      await vi.runAllTimersAsync();
    } finally {
      stderr.mockRestore();
    }

    expect(lines.join('')).not.toContain(marker);
    const events = lines.map((line): unknown => JSON.parse(line));
    expect(events).toEqual(
      expect.arrayContaining([
        { level: 'error', event: 'sweep.failed', sweep: 'secret_versions', code: 'internal' },
        { level: 'error', event: 'sweep.failed', sweep: 'projects', code: 'internal' },
        { level: 'error', event: 'sweep.failed', sweep: 'ledger_retention', code: 'internal' },
      ]),
    );
    expect(events).toHaveLength(4);
  });
});


describe('startBackupSweep', () => {
  it('waits a full interval without a verified backup, skips overlaps and drains before shutdown', async () => {
    vi.useFakeTimers();
    const startedAt = '2026-09-22T08:00:00.000Z';
    vi.setSystemTime(new Date(startedAt));
    let finish: (value: Result<void, AppError>) => void = () => {};
    const backup = vi.fn<(nowIso: string) => Promise<Result<void, AppError>>>(() => new Promise<Result<void, AppError>>((resolve) => { finish = resolve; }));
    const handle = startBackupSweep({ nowIso: () => new Date().toISOString() }, backup, 6, () => null);
    await vi.advanceTimersByTimeAsync(21_599_999);
    expect(backup).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(backup).toHaveBeenCalledWith('2026-09-22T14:00:00.000Z');
    await vi.advanceTimersByTimeAsync(21_600_000);
    expect(backup).toHaveBeenCalledTimes(1);
    const closed = vi.fn();
    const drain = handle.close().then(closed);
    expect(closed).not.toHaveBeenCalled();
    finish(ok(undefined));
    await drain;
    await vi.advanceTimersByTimeAsync(21_600_000);
    expect(backup).toHaveBeenCalledTimes(1);
  });

  it('schedules the first backup against the restored time and then repeats on the interval', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-22T08:00:00.000Z'));
    const backup = vi.fn(() => Promise.resolve(ok(undefined)));
    const clock = { nowIso: () => new Date().toISOString() };
    const handle = startBackupSweep(clock, backup, 6, () => '2026-09-22T03:00:00.000Z');
    try {
      await vi.advanceTimersByTimeAsync(3_599_999);
      expect(backup).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(backup).toHaveBeenCalledExactlyOnceWith('2026-09-22T09:00:00.000Z');
      await vi.advanceTimersByTimeAsync(21_600_000);
      expect(backup).toHaveBeenCalledTimes(2);
      expect(backup).toHaveBeenLastCalledWith('2026-09-22T15:00:00.000Z');
    } finally {
      await handle.close();
    }
  });

  it('starts an overdue backup immediately and cancels a pending first backup on close', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-22T08:00:00.000Z'));
    const clock = { nowIso: () => new Date().toISOString() };
    const backup = vi.fn(() => Promise.resolve(ok(undefined)));
    const overdue = startBackupSweep(clock, backup, 6, () => '2026-09-22T01:00:00.000Z');
    try {
      expect(backup).toHaveBeenCalledExactlyOnceWith('2026-09-22T08:00:00.000Z');
    } finally {
      await overdue.close();
    }
    const pending = startBackupSweep(clock, backup, 6, () => '2026-09-22T03:00:00.000Z');
    await pending.close();
    await vi.advanceTimersByTimeAsync(21_600_000);
    expect(backup).toHaveBeenCalledTimes(1);
  });

  it('logs only failure classifications and keeps scheduling after failures', async () => {
    vi.useFakeTimers();
    const log = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const marker = 'planted-backup-failure-detail';
    const failure = new TypeError(`message: ${marker}`);
    failure.name = `name: ${marker}`;
    const backup = vi.fn<() => Promise<Result<void, AppError>>>()
      .mockResolvedValueOnce(err(conflict(marker)))
      .mockRejectedValueOnce(failure)
      .mockResolvedValue(ok(undefined));
    const clock = { nowIso: () => '2026-09-22T08:00:00.000Z' };
    const disabled = startBackupSweep(clock, undefined, 1, undefined);
    await disabled.close();
    const handle = startBackupSweep(clock, backup, 1, () => null);
    try {
      await vi.advanceTimersByTimeAsync(10_800_000);
      expect(backup).toHaveBeenCalledTimes(3);
      const lines = log.mock.calls.map(([line]) => String(line));
      expect(lines.join('')).not.toContain(marker);
      expect(lines.map((line): unknown => JSON.parse(line))).toEqual([
        { level: 'error', event: 'sweep.failed', sweep: 'backup', code: 'conflict' },
        { level: 'error', event: 'sweep.failed', sweep: 'backup', code: 'internal' },
      ]);
    } finally {
      await handle.close();
      log.mockRestore();
    }
  });
});
