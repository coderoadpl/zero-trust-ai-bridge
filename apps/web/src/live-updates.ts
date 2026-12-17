import {
  EVENT_STREAM_CLIENT,
  EVENT_STREAM_RECONNECT_BY_END_REASON,
  eventStreamRefusalReason,
  reconnectDelayMs,
  type StreamEvent,
} from '#core/contract/index.js';
import type { AppError, EventStreamEndReason, Result } from '#core/domain/index.js';

export type LiveMode = 'live' | 'polling';

export type StatusStreamEvent = Extract<StreamEvent, { name: 'project.status' | 'release.status' }>;

export type OpenOwnerEvents = (signal: AbortSignal) => Promise<Result<AsyncIterable<StreamEvent>, AppError>>;

interface LiveUpdatesDeps {
  open: OpenOwnerEvents;
  onStatusEvent: (event: StatusStreamEvent) => void;
  onNotify: (event: StatusStreamEvent) => void;
  onReadAll: () => void;
  onMode: (mode: LiveMode) => void;
  isVisible: () => boolean;
}

interface LiveUpdatesHandle {
  stop: () => void;
  becameVisible: () => void;
}

type StreamOutcome = { kind: 'end'; reason: EventStreamEndReason } | { kind: 'dropped' } | { kind: 'no_ready' } | { kind: 'silent' } | { kind: 'stopped' };

type Settled<T> = { kind: 'value'; value: T } | { kind: 'timeout' } | { kind: 'stopped' } | { kind: 'failed' };

const within = <T>(work: Promise<T>, ms: number, signal: AbortSignal): Promise<Settled<T>> =>
  new Promise((resolve) => {
    if (signal.aborted) {
      resolve({ kind: 'stopped' });
      return;
    }
    const settle = (outcome: Settled<T>) => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      resolve(outcome);
    };
    const onAbort = () => {
      settle({ kind: 'stopped' });
    };
    const timer = setTimeout(() => {
      settle({ kind: 'timeout' });
    }, Math.max(0, ms));
    signal.addEventListener('abort', onAbort, { once: true });
    work.then(
      (value) => {
        settle({ kind: 'value', value });
      },
      () => {
        settle({ kind: 'failed' });
      },
    );
  });

const seconds = (value: number): number => value * 1_000;

export const startLiveUpdates = (deps: LiveUpdatesDeps): LiveUpdatesHandle => {
  const lifetime = new AbortController();
  let mode: LiveMode = 'polling';
  let attempt = 0;
  let poll: ReturnType<typeof setInterval> | null = null;
  let retry: ReturnType<typeof setTimeout> | null = null;
  let missedWhileHidden = false;

  const setMode = (next: LiveMode) => {
    if (next === mode) return;
    mode = next;
    deps.onMode(next);
  };

  const readAllWhenVisible = () => {
    if (deps.isVisible()) deps.onReadAll();
    else missedWhileHidden = true;
  };

  const statusEvent = (event: StatusStreamEvent) => {
    if (deps.isVisible()) deps.onStatusEvent(event);
    else missedWhileHidden = true;
    if (!lifetime.signal.aborted) deps.onNotify(event);
  };

  const startPolling = () => {
    setMode('polling');
    if (poll !== null) return;
    poll = setInterval(() => {
      if (deps.isVisible()) deps.onReadAll();
    }, seconds(EVENT_STREAM_CLIENT.fallbackPollSeconds));
  };

  const stopPolling = () => {
    if (poll !== null) clearInterval(poll);
    poll = null;
  };

  const consume = async (events: AsyncIterable<StreamEvent>, readyBy: number): Promise<StreamOutcome> => {
    const iterator = events[Symbol.asyncIterator]();
    let ready = false;
    let silenceMs = 0;
    try {
      for (;;) {
        const next = await within(iterator.next(), ready ? silenceMs : readyBy - Date.now(), lifetime.signal);
        if (next.kind === 'stopped') return { kind: 'stopped' };
        if (next.kind === 'timeout') return { kind: ready ? 'silent' : 'no_ready' };
        if (next.kind === 'failed' || next.value.done === true) return { kind: 'dropped' };
        const event = next.value.value;
        if (event.name === 'end') return { kind: 'end', reason: event.data.reason };
        if (event.name === 'ready') {
          ready = true;
          attempt = 0;
          silenceMs = seconds(EVENT_STREAM_CLIENT.silenceHeartbeats * event.data.heartbeatSeconds);
          stopPolling();
          setMode('live');
          readAllWhenVisible();
        }
        if (event.name === 'project.status' || event.name === 'release.status') statusEvent(event);
      }
    } finally {
      void Promise.resolve(iterator.return?.()).catch(() => undefined);
    }
  };

  const reconnectAfter = (ms: number) => {
    retry = setTimeout(() => {
      retry = null;
      connect();
    }, ms);
  };

  const reconnectWithBackoff = () => {
    startPolling();
    reconnectAfter(reconnectDelayMs(attempt));
    attempt += 1;
  };

  const settle = (outcome: StreamOutcome) => {
    if (outcome.kind === 'stopped') return;
    if (outcome.kind === 'no_ready' || outcome.kind === 'silent') {
      startPolling();
      reconnectAfter(seconds(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds));
      return;
    }
    if (outcome.kind === 'dropped') {
      reconnectWithBackoff();
      return;
    }
    const action = EVENT_STREAM_RECONNECT_BY_END_REASON[outcome.reason];
    if (action === 'reopen_now') {
      connect();
      return;
    }
    if (action === 'reopen_after_delay') {
      reconnectWithBackoff();
      return;
    }
    startPolling();
    readAllWhenVisible();
  };

  const session = async (): Promise<StreamOutcome | 'refused_until_reload' | 'refused'> => {
    const stream = new AbortController();
    const abortStream = () => {
      stream.abort();
    };
    lifetime.signal.addEventListener('abort', abortStream, { once: true });
    try {
      const readyBy = Date.now() + seconds(EVENT_STREAM_CLIENT.readyTimeoutSeconds);
      const opened = await within(deps.open(stream.signal), readyBy - Date.now(), lifetime.signal);
      if (opened.kind === 'stopped') return { kind: 'stopped' };
      if (opened.kind === 'timeout') return { kind: 'no_ready' };
      if (opened.kind === 'failed') return { kind: 'dropped' };
      if (!opened.value.ok) return eventStreamRefusalReason(opened.value.error) === 'events_disabled' ? 'refused_until_reload' : 'refused';
      return await consume(opened.value.value, readyBy);
    } finally {
      lifetime.signal.removeEventListener('abort', abortStream);
      stream.abort();
    }
  };

  function connect() {
    if (lifetime.signal.aborted) return;
    void session().then((outcome) => {
      if (lifetime.signal.aborted) return;
      if (outcome === 'refused_until_reload') {
        startPolling();
        return;
      }
      if (outcome === 'refused') {
        startPolling();
        reconnectAfter(seconds(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds));
        return;
      }
      settle(outcome);
    });
  }

  deps.onMode(mode);
  startPolling();
  connect();

  return {
    stop: () => {
      lifetime.abort();
      stopPolling();
      if (retry !== null) clearTimeout(retry);
      retry = null;
    },
    becameVisible: () => {
      if (lifetime.signal.aborted || (mode === 'live' && !missedWhileHidden)) return;
      missedWhileHidden = false;
      deps.onReadAll();
    },
  };
};
