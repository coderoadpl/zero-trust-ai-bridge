import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createReadBudget, createReloadScheduler, sharedRead, type LiveMarks } from './live-loader.js';

const windowMs = 1_000;

const summary = (marks: LiveMarks) => ({ all: marks.all, projectIds: [...marks.projectIds].sort(), releases: marks.releases });

describe('live reload scheduler', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('flushes the first mark at once, merges the rest of the window into one trailing flush and starts a new window after it', async () => {
    const flushed: ReturnType<typeof summary>[] = [];
    const scheduler = createReloadScheduler({ windowMs, flush: (marks) => flushed.push(summary(marks)) });

    scheduler.mark({ kind: 'project', id: 'a' });
    scheduler.mark({ kind: 'project', id: 'b' });
    scheduler.mark({ kind: 'release', id: 'r' });
    scheduler.mark({ kind: 'project', id: 'b' });
    expect(flushed).toEqual([{ all: false, projectIds: ['a'], releases: false }]);

    await vi.advanceTimersByTimeAsync(windowMs - 1);
    expect(flushed).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(flushed.at(-1)).toEqual({ all: false, projectIds: ['b'], releases: true });

    await vi.advanceTimersByTimeAsync(windowMs);
    scheduler.mark({ kind: 'all' });
    expect(flushed.at(-1)).toEqual({ all: true, projectIds: [], releases: false });
    expect(flushed).toHaveLength(3);
  });

  it('flushes nothing after stop, neither a waiting trailing flush nor a new mark', async () => {
    const flush = vi.fn();
    const scheduler = createReloadScheduler({ windowMs, flush });
    scheduler.mark({ kind: 'all' });
    scheduler.mark({ kind: 'release', id: 'r' });

    scheduler.stop();
    scheduler.mark({ kind: 'all' });
    await vi.advanceTimersByTimeAsync(windowMs * 3);

    expect(flush).toHaveBeenCalledTimes(1);
  });

  it('spends a read budget within a sliding window and frees it as the window passes', async () => {
    const budget = createReadBudget({ limit: 3, windowMs });

    expect([budget.take(2), budget.take(1), budget.take(1)]).toEqual([true, true, false]);
    await vi.advanceTimersByTimeAsync(windowMs);
    expect([budget.take(3), budget.take(1)]).toEqual([true, false]);
  });
});

describe('shared read', () => {
  it('starts the read once however often it is asked for', async () => {
    const read = vi.fn(() => Promise.resolve(7));
    const shared = sharedRead(read);

    expect(await Promise.all([shared(), shared(), shared()])).toEqual([7, 7, 7]);
    expect(read).toHaveBeenCalledTimes(1);
  });
});
