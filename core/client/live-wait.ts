import { EVENT_STREAM_CLIENT, EVENT_STREAM_RECONNECT_BY_END_REASON, reconnectDelayMs, type StreamEvent } from '#core/contract/index.js';
import type { AppError, EventStreamEndReason, Result } from '#core/domain/index.js';

type Read<T> = Result<T, AppError>;

type StatusStreamEvent = Extract<StreamEvent, { name: 'project.status' | 'release.status' }>;

export interface LiveWaitSpec<T> {
  open: (signal: AbortSignal) => Promise<Result<AsyncIterable<StreamEvent>, AppError>>;
  read: () => Promise<Read<T>>;
  settled: (read: Read<T>) => boolean;
  concerns: (event: StatusStreamEvent) => boolean;
  timeoutMs: number;
  pollDelayMs: (attempt: number) => number;
  signal?: AbortSignal | undefined;
  msPerSecond?: number | undefined;
}

export type LiveWaitOutcome<T> = { kind: 'settled'; read: Read<T> } | { kind: 'timed_out'; read: Read<T> } | { kind: 'aborted' };

type StreamStep<T> =
  | { kind: 'finished'; outcome: LiveWaitOutcome<T> }
  | { kind: 'deadline' }
  | { kind: 'poll_rest' }
  | { kind: 'reopen_now' }
  | { kind: 'reopen_after_delay' }
  | { kind: 'revoked' };

type Raced<T> = { kind: 'value'; value: T } | { kind: 'failed' } | { kind: 'timeout' };

const sleep = (ms: number, signal: AbortSignal | undefined): Promise<void> =>
  new Promise((resolve) => {
    const done = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, signal?.aborted === true ? 0 : ms);
    signal?.addEventListener('abort', done, { once: true });
  });

const within = <T>(work: Promise<T>, ms: number, signal: AbortSignal): Promise<Raced<T>> =>
  new Promise((resolve) => {
    const finish = (outcome: Raced<T>): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      resolve(outcome);
    };
    const onAbort = (): void => {
      finish({ kind: 'timeout' });
    };
    const timer = setTimeout(onAbort, Math.max(0, ms));
    signal.addEventListener('abort', onAbort, { once: true });
    work.then(
      (value) => {
        finish({ kind: 'value', value });
      },
      () => {
        finish({ kind: 'failed' });
      },
    );
  });

async function* framesOf(iterable: AsyncIterable<StreamEvent>): AsyncGenerator<StreamEvent, void, undefined> {
  for await (const event of iterable) yield event;
}

const STEP_BY_RECONNECT = {
  reopen_now: { kind: 'reopen_now' },
  reopen_after_delay: { kind: 'reopen_after_delay' },
  stop: { kind: 'revoked' },
} as const;

const endStep = (reason: EventStreamEndReason): StreamStep<never> => STEP_BY_RECONNECT[EVENT_STREAM_RECONNECT_BY_END_REASON[reason]];

export const liveWait = async <T>(spec: LiveWaitSpec<T>): Promise<LiveWaitOutcome<T>> => {
  const msPerSecond = spec.msPerSecond ?? 1000;
  const deadline = Date.now() + spec.timeoutMs;
  const aborted = (): boolean => spec.signal?.aborted === true;
  let reconnects = 0;

  const check = async (): Promise<{ outcome: LiveWaitOutcome<T> | null; retry: boolean }> => {
    const read = await spec.read();
    if (aborted()) return { outcome: { kind: 'aborted' }, retry: false };
    if (spec.settled(read)) return { outcome: { kind: 'settled', read }, retry: false };
    return { outcome: null, retry: !read.ok };
  };

  const pollUntil = async (until: number): Promise<LiveWaitOutcome<T>> => {
    for (let attempt = 0; ; attempt += 1) {
      const read = await spec.read();
      if (aborted()) return { kind: 'aborted' };
      if (spec.settled(read)) return { kind: 'settled', read };
      const remaining = until - Date.now();
      if (remaining <= 0) return { kind: 'timed_out', read };
      await sleep(Math.min(spec.pollDelayMs(attempt), remaining), spec.signal);
      if (aborted()) return { kind: 'aborted' };
    }
  };

  const nextRetry = (retry: boolean, attempts: number): { at: number | null; attempts: number } =>
    retry ? { at: Date.now() + spec.pollDelayMs(attempts), attempts: attempts + 1 } : { at: null, attempts: 0 };

  const lastRead = async (): Promise<LiveWaitOutcome<T>> => {
    const read = await spec.read();
    if (aborted()) return { kind: 'aborted' };
    return { kind: spec.settled(read) ? 'settled' : 'timed_out', read };
  };

  const follow = async (frames: AsyncGenerator<StreamEvent, void, undefined>, signal: AbortSignal, readyBy: number): Promise<StreamStep<T>> => {
    let silenceMs: number | null = null;
    let pending: Promise<IteratorResult<StreamEvent, void>> | null = null;
    let retryAt: number | null = null;
    let retries = 0;
    let lastFrameAt = Date.now();
    for (;;) {
      const now = Date.now();
      const remaining = deadline - now;
      if (remaining <= 0) return { kind: 'deadline' };
      const watchdogMs: number = silenceMs === null ? readyBy - now : lastFrameAt + silenceMs - now;
      const retryMs = retryAt === null ? Number.POSITIVE_INFINITY : retryAt - now;
      pending ??= frames.next();
      const step: Raced<IteratorResult<StreamEvent, void>> = await within(pending, Math.min(watchdogMs, remaining, retryMs), signal);
      if (aborted()) return { kind: 'finished', outcome: { kind: 'aborted' } };
      if (step.kind === 'timeout') {
        if (retryMs < Math.min(watchdogMs, remaining)) {
          const read = await check();
          if (read.outcome !== null) return { kind: 'finished', outcome: read.outcome };
          ({ at: retryAt, attempts: retries } = nextRetry(read.retry, retries));
          continue;
        }
        return watchdogMs < remaining ? { kind: 'poll_rest' } : { kind: 'deadline' };
      }
      pending = null;
      lastFrameAt = Date.now();
      if (step.kind === 'failed' || step.value.done === true) return { kind: 'reopen_after_delay' };
      const event: StreamEvent = step.value.value;
      if (event.name === 'end') return endStep(event.data.reason);
      if (event.name === 'heartbeat') {
        reconnects = 0;
        continue;
      }
      if (event.name === 'ready') {
        silenceMs = EVENT_STREAM_CLIENT.silenceHeartbeats * event.data.heartbeatSeconds * msPerSecond;
      } else if (silenceMs === null || !spec.concerns(event)) continue;
      const read = await check();
      if (read.outcome !== null) return { kind: 'finished', outcome: read.outcome };
      ({ at: retryAt, attempts: retries } = nextRetry(read.retry, retries));
      lastFrameAt = Date.now();
    }
  };

  const streamOnce = async (): Promise<StreamStep<T>> => {
    const controller = new AbortController();
    const relay = (): void => {
      controller.abort();
    };
    spec.signal?.addEventListener('abort', relay, { once: true });
    const readyBy = Date.now() + EVENT_STREAM_CLIENT.readyTimeoutSeconds * msPerSecond;
    try {
      const opened = await within(spec.open(controller.signal), Math.min(readyBy, deadline) - Date.now(), controller.signal);
      if (aborted()) return { kind: 'finished', outcome: { kind: 'aborted' } };
      if (opened.kind === 'timeout') return readyBy < deadline ? { kind: 'poll_rest' } : { kind: 'deadline' };
      if (opened.kind === 'failed' || !opened.value.ok) return { kind: 'poll_rest' };
      const frames = framesOf(opened.value.value);
      try {
        return await follow(frames, controller.signal, readyBy);
      } finally {
        controller.abort();
        void frames.return(undefined).catch(() => undefined);
      }
    } finally {
      controller.abort();
      spec.signal?.removeEventListener('abort', relay);
    }
  };

  for (;;) {
    if (aborted()) return { kind: 'aborted' };
    if (Date.now() >= deadline) return lastRead();
    const step = await streamOnce();
    if (step.kind === 'finished') return step.outcome;
    if (step.kind === 'deadline') return lastRead();
    if (step.kind === 'poll_rest') return pollUntil(deadline);
    if (step.kind === 'revoked') return (await check()).outcome ?? pollUntil(deadline);
    if (step.kind === 'reopen_after_delay') {
      const until = Math.min(deadline, Date.now() + (reconnectDelayMs(reconnects) * msPerSecond) / 1000);
      reconnects += 1;
      const polled = await pollUntil(until);
      if (polled.kind !== 'timed_out' || until >= deadline) return polled;
    }
  }
};
