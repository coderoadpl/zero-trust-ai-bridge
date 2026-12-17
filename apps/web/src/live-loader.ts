export const LIVE_RELOAD_WINDOW_MS = 10_000;

export const LIVE_ITEM_READS_PER_MINUTE = 8;

export type LiveMark = { kind: 'project'; id: string } | { kind: 'release'; id: string } | { kind: 'all' };

export interface LiveMarks {
  all: boolean;
  projectIds: ReadonlySet<string>;
  releases: boolean;
}

interface ReloadScheduler {
  mark: (mark: LiveMark) => void;
  stop: () => void;
}

const emptyMarks = (): { all: boolean; projectIds: Set<string>; releases: boolean } => ({ all: false, projectIds: new Set(), releases: false });

export const createReloadScheduler = ({ windowMs, flush }: { windowMs: number; flush: (marks: LiveMarks) => void }): ReloadScheduler => {
  let pending: ReturnType<typeof emptyMarks> | null = null;
  let lastFlushAt: number | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;

  const flushNow = () => {
    timer = null;
    const marks = pending;
    pending = null;
    if (stopped || marks === null) return;
    lastFlushAt = Date.now();
    flush(marks);
  };

  return {
    mark: (mark) => {
      if (stopped) return;
      pending ??= emptyMarks();
      if (mark.kind === 'all') pending.all = true;
      else if (mark.kind === 'project') pending.projectIds.add(mark.id);
      else pending.releases = true;
      if (timer !== null) return;
      const wait = lastFlushAt === null ? 0 : lastFlushAt + windowMs - Date.now();
      if (wait <= 0) flushNow();
      else timer = setTimeout(flushNow, wait);
    },
    stop: () => {
      stopped = true;
      if (timer !== null) clearTimeout(timer);
      timer = null;
      pending = null;
    },
  };
};

export interface ReadBudget {
  take: (cost: number) => boolean;
}

export const createReadBudget = ({ limit, windowMs }: { limit: number; windowMs: number }): ReadBudget => {
  const spent: number[] = [];
  return {
    take: (cost) => {
      const now = Date.now();
      while (spent.length > 0 && (spent[0] ?? now) <= now - windowMs) spent.shift();
      if (spent.length + cost > limit) return false;
      for (let index = 0; index < cost; index += 1) spent.push(now);
      return true;
    },
  };
};

export const sharedRead = <T>(read: () => Promise<T>): (() => Promise<T>) => {
  let started: Promise<T> | null = null;
  return () => (started ??= read());
};
