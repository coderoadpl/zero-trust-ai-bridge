import { describe, expect, it } from 'vitest';

import { EVENT_STREAM_CLIENT, EVENT_STREAM_RESPONSE_HEADERS, encodeStreamEvent, type StreamEvent } from '#core/contract/index.js';
import { appError, err, ok, type AppError, type Result } from '#core/domain/index.js';

import { createApiClient } from './http.js';
import { liveWait, type LiveWaitSpec } from './live-wait.js';
import { isTransientReadError, networkError } from './transport.js';

const msPerSecond = 20;
const credentialId = '00000000-0000-4000-8000-000000000013';
const projectId = '00000000-0000-4000-8000-000000000011';
const otherProjectId = '00000000-0000-4000-8000-000000000012';
const releaseId = '00000000-0000-4000-8000-000000000014';

const ready = (heartbeatSeconds = 1): StreamEvent => ({ name: 'ready', data: { scope: 'agent', heartbeatSeconds, idleSeconds: 30 } });
const heartbeat: StreamEvent = { name: 'heartbeat', data: {} };
const decided = (id = projectId): StreamEvent => ({ name: 'project.status', data: { projectId: id, credentialId, status: 'executed' } });
const end = (reason: 'idle' | 'shutdown' | 'revoked'): StreamEvent => ({ name: 'end', data: { reason } });

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

interface Stream {
  send: (event: StreamEvent) => void;
  drop: () => void;
  aborted: () => boolean;
}

interface FakeBridge {
  log: string[];
  streams: Stream[];
  openTimes: number[];
  client: ReturnType<typeof createApiClient>;
}

type Opening = (stream: Stream, index: number) => void;

const refusal = (status: number, code: string, details: unknown): Response => Response.json({ ok: false, error: { code, message: code, details } }, { status });

const fakeBridge = (onOpen: Opening, refuse?: (index: number) => Response | Error | null): FakeBridge => {
  const log: string[] = [];
  const streams: Stream[] = [];
  const openTimes: number[] = [];
  const client = createApiClient({
    baseUrl: 'http://127.0.0.1:47310',
    fetchImpl: (_input, init) => {
      const index = openTimes.length;
      openTimes.push(Date.now());
      log.push('open');
      const refused = refuse?.(index) ?? null;
      if (refused instanceof Error) return Promise.reject(refused);
      if (refused !== null) return Promise.resolve(refused);
      let closed = false;
      let controllerOf: ReadableStreamDefaultController<Uint8Array> | null = null;
      const signal = init?.signal ?? null;
      const stream: Stream = {
        send: (event) => {
          if (closed) return;
          log.push(event.name === 'project.status' || event.name === 'release.status' ? `${event.name}:${event.data.status}` : event.name);
          controllerOf?.enqueue(new TextEncoder().encode(encodeStreamEvent(event)));
        },
        drop: () => {
          if (closed) return;
          closed = true;
          log.push('drop');
          controllerOf?.close();
        },
        aborted: () => signal?.aborted === true,
      };
      const body = new ReadableStream<Uint8Array>({
        start: (controller) => {
          controllerOf = controller;
          signal?.addEventListener('abort', () => {
            if (closed) return;
            closed = true;
            controller.error(new Error('aborted'));
          });
        },
      });
      streams.push(stream);
      queueMicrotask(() => {
        onOpen(stream, index);
      });
      return Promise.resolve(new Response(body, { headers: EVENT_STREAM_RESPONSE_HEADERS }));
    },
  });
  return { log, streams, openTimes, client };
};

interface State {
  status: string;
  reads: number;
}

type Spec = LiveWaitSpec<State>;

const waitOn = (bridge: FakeBridge, state: State, overrides: Partial<Spec> = {}) =>
  liveWait<State>({
    open: (signal) => bridge.client.agentEvents(signal),
    read: () => {
      state.reads += 1;
      bridge.log.push(`read:${state.status}`);
      return Promise.resolve(ok({ ...state }));
    },
    settled: (read) => !read.ok || read.value.status === 'executed',
    concerns: (event) => event.name === 'project.status' && event.data.projectId === projectId,
    timeoutMs: 2000,
    pollDelayMs: () => 5,
    msPerSecond,
    ...overrides,
  });

const statusOf = (outcome: Awaited<ReturnType<typeof waitOn>>): string => {
  if (outcome.kind === 'aborted') return 'aborted';
  return `${outcome.kind}:${outcome.read.ok ? outcome.read.value.status : outcome.read.error.code}`;
};

describe('live wait: subscribe, then read', () => {
  it('reads after ready, so a decision committed before ready is in the read and nothing is polled', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream) => {
      state.status = 'executed';
      stream.send(ready());
    });

    const outcome = await waitOn(bridge, state);

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(bridge.log).toEqual(['open', 'ready', 'read:executed']);
    expect(bridge.streams[0]?.aborted()).toBe(true);
  });

  it('learns a decision landing after the read from its event, ignoring events of other items', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
      void sleep(10).then(() => {
        stream.send({ name: 'release.status', data: { releaseId, credentialId, status: 'approved' } });
        stream.send(decided(otherProjectId));
        state.status = 'executed';
        stream.send(decided());
      });
    });

    const outcome = await waitOn(bridge, state);

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(bridge.log).toEqual(['open', 'ready', 'read:submitted', 'release.status:approved', 'project.status:executed', 'project.status:executed', 'read:executed']);
    expect(bridge.openTimes).toHaveLength(1);
  });

  it('does not read on a status event that arrives before ready', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream) => {
      stream.send(decided());
      state.status = 'executed';
      stream.send(ready());
    });

    await waitOn(bridge, state);

    expect(bridge.log).toEqual(['open', 'project.status:executed', 'ready', 'read:executed']);
  });

  it('returns a read error that is not rate_limited at once, as the poll does', async () => {
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
    });
    const outcome = await waitOn(bridge, { status: 'submitted', reads: 0 }, { read: () => Promise.resolve(err(appError('not_found', 'gone'))) });

    expect(statusOf(outcome)).toBe('settled:not_found');
  });
});

describe('live wait: fallback to polling', () => {
  const refusals: ReadonlyArray<readonly [string, (index: number) => Response | Error]> = [
    ['events_disabled', () => refusal(404, 'not_found', { reason: 'events_disabled' })],
    ['event_stream_cap of the credential', () => refusal(429, 'rate_limited', { reason: 'event_stream_cap', scope: 'credential', limit: 4 })],
    ['event_stream_cap of the server', () => refusal(429, 'rate_limited', { reason: 'event_stream_cap', scope: 'server', limit: 64 })],
    ['kill_switch', () => refusal(403, 'forbidden', { reason: 'kill_switch' })],
    ['an unauthorized open', () => refusal(401, 'unauthorized', null)],
    ['a network error', () => new Error('refused')],
    ['a non-stream answer', () => new Response('<html></html>', { headers: { 'content-type': 'text/html' } })],
  ];

  for (const [label, refuse] of refusals) {
    it(`polls for the rest of the wait after ${label}, opening the stream once`, async () => {
      const state: State = { status: 'submitted', reads: 0 };
      const bridge = fakeBridge(() => undefined, refuse);
      const outcome = await waitOn(bridge, state, {
        read: () => {
          state.reads += 1;
          if (state.reads === 3) state.status = 'executed';
          return Promise.resolve(ok({ ...state }));
        },
      });

      expect(statusOf(outcome)).toBe('settled:executed');
      expect([bridge.openTimes.length, state.reads]).toEqual([1, 3]);
    });
  }

  it('treats a stream whose reader throws as a drop and reopens, then polls when the reopen is refused', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    let opens = 0;
    const throwing: AsyncIterable<StreamEvent> = {
      [Symbol.asyncIterator]: () => ({ next: () => Promise.reject(new Error('socket reset')) }),
    };
    const outcome = await waitOn(fakeBridge(() => undefined), state, {
      open: () => {
        opens += 1;
        return Promise.resolve(opens === 1 ? ok(throwing) : err(appError('not_found', 'off', { reason: 'events_disabled' })));
      },
      read: () => {
        state.reads += 1;
        return Promise.resolve(ok({ ...state, status: opens >= 2 ? 'executed' : 'submitted' }));
      },
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(opens).toBe(2);
    expect(state.reads).toBeGreaterThan(1);
  });

  it('polls when ready does not arrive within readyTimeoutSeconds', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge(() => undefined);
    const started = Date.now();
    const outcome = await waitOn(bridge, state, {
      read: () => {
        state.reads += 1;
        return Promise.resolve(ok({ ...state, status: 'executed' }));
      },
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(Date.now() - started).toBeGreaterThanOrEqual(EVENT_STREAM_CLIENT.readyTimeoutSeconds * msPerSecond - 5);
    expect([bridge.openTimes.length, bridge.streams[0]?.aborted()]).toEqual([1, true]);
  });

  it('bounds an open that never answers by readyTimeoutSeconds, aborts it and settles from polling', async () => {
    const signals: AbortSignal[] = [];
    const started = Date.now();
    const outcome = await waitOn(fakeBridge(() => undefined), { status: 'executed', reads: 0 }, {
      open: (signal) => {
        signals.push(signal);
        return new Promise(() => undefined);
      },
    });

    const readyTimeoutMs = EVENT_STREAM_CLIENT.readyTimeoutSeconds * msPerSecond;
    expect(statusOf(outcome)).toBe('settled:executed');
    expect(Date.now() - started).toBeGreaterThanOrEqual(readyTimeoutMs - 5);
    expect(Date.now() - started).toBeLessThan(readyTimeoutMs + 100);
    expect(signals.map((signal) => signal.aborted)).toEqual([true]);
  });

  it('returns at the wait deadline while an open still hangs, when the deadline comes before readyTimeoutSeconds', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const signals: AbortSignal[] = [];
    const started = Date.now();
    const outcome = await waitOn(fakeBridge(() => undefined), state, {
      timeoutMs: 60,
      open: (signal) => {
        signals.push(signal);
        return new Promise(() => undefined);
      },
    });

    expect(statusOf(outcome)).toBe('timed_out:submitted');
    expect(Date.now() - started).toBeLessThan(60 + 5 + 60);
    expect([state.reads, signals[0]?.aborted]).toEqual([1, true]);
  });

  it('counts the open towards the ready timeout, so a slow open and a late ready add no second timeout', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const readyTimeoutMs = EVENT_STREAM_CLIENT.readyTimeoutSeconds * msPerSecond;
    const bridge = fakeBridge(() => undefined);
    const started = Date.now();
    const outcome = await waitOn(bridge, state, {
      open: async (signal) => {
        await sleep(readyTimeoutMs / 2);
        return bridge.client.agentEvents(signal);
      },
      read: () => {
        state.reads += 1;
        return Promise.resolve(ok({ ...state, status: 'executed' }));
      },
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(Date.now() - started).toBeLessThan(readyTimeoutMs + 60);
    expect(bridge.streams[0]?.aborted()).toBe(true);
  });

  it('polls when nothing arrives for silenceHeartbeats heartbeats, and heartbeats keep the stream alive until then', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const heartbeatSeconds = 2;
    const silenceMs = EVENT_STREAM_CLIENT.silenceHeartbeats * heartbeatSeconds * msPerSecond;
    let lastFrame = 0;
    const bridge = fakeBridge((stream) => {
      stream.send(ready(heartbeatSeconds));
      void (async () => {
        for (let beat = 0; beat < 4; beat += 1) {
          await sleep(silenceMs / 2);
          stream.send(heartbeat);
        }
        lastFrame = Date.now();
      })();
    });

    const outcome = await waitOn(bridge, state, {
      read: () => {
        state.reads += 1;
        return Promise.resolve(ok({ ...state, status: state.reads === 1 ? 'submitted' : 'executed' }));
      },
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(bridge.log.filter((entry) => entry === 'heartbeat')).toHaveLength(4);
    expect(Date.now() - lastFrame).toBeGreaterThanOrEqual(silenceMs - 5);
    expect(bridge.openTimes).toHaveLength(1);
  });
});

describe('live wait: reconnect by end reason', () => {
  it('reopens at once after idle and reads again after the new ready', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream, index) => {
      stream.send(ready());
      if (index === 0) {
        void sleep(5).then(() => {
          state.status = 'executed';
          stream.send(end('idle'));
        });
      }
    });

    const outcome = await waitOn(bridge, state);

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(bridge.log).toEqual(['open', 'ready', 'read:submitted', 'end', 'open', 'ready', 'read:executed']);
  });

  for (const [label, finish] of [
    ['shutdown', (stream: Stream) => {
      stream.send(end('shutdown'));
    }],
    ['a drop without end', (stream: Stream) => {
      stream.drop();
    }],
  ] as const) {
    it(`reopens after the reconnect delay on ${label}, polling in between`, async () => {
      const state: State = { status: 'submitted', reads: 0 };
      const bridge = fakeBridge((stream, index) => {
        if (index > 0) state.status = 'executed';
        stream.send(ready());
        if (index === 0) {
          void sleep(5).then(() => {
            finish(stream);
          });
        }
      });

      const outcome = await waitOn(bridge, state, { pollDelayMs: () => 4 });

      const [first = 0, second = 0] = bridge.openTimes;
      expect(statusOf(outcome)).toBe('settled:executed');
      expect(second - first).toBeGreaterThanOrEqual(EVENT_STREAM_CLIENT.reconnectBaseMs * (msPerSecond / 1000) - 2);
      expect(bridge.log.slice(0, 3)).toEqual(['open', 'ready', 'read:submitted']);
      expect(bridge.log.filter((entry) => entry === 'read:submitted').length).toBeGreaterThan(1);
      expect(bridge.log.slice(-3)).toEqual(['open', 'ready', 'read:executed']);
    });
  }

  it('doubles the reconnect delay on repeated drops', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream, index) => {
      if (index === 3) state.status = 'executed';
      stream.send(ready());
      if (index < 3) {
        void sleep(1).then(() => {
          stream.drop();
        });
      }
    });

    const outcome = await waitOn(bridge, state, { pollDelayMs: () => 1_000 });

    const gaps = bridge.openTimes.slice(1).map((time, index) => time - (bridge.openTimes[index] ?? 0));
    const unit = EVENT_STREAM_CLIENT.reconnectBaseMs * (msPerSecond / 1000);
    expect(statusOf(outcome)).toBe('settled:executed');
    expect(gaps.map((gap, index) => gap >= unit * 2 ** index - 2)).toEqual([true, true, true]);
  });

  it('keeps the reconnect delay at its base when a heartbeat proved the stream alive before the drop', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const unit = EVENT_STREAM_CLIENT.reconnectBaseMs * (msPerSecond / 1000);
    const bridge = fakeBridge((stream, index) => {
      if (index === 3) state.status = 'executed';
      stream.send(ready());
      if (index < 3) {
        stream.send(heartbeat);
        void sleep(1).then(() => {
          stream.drop();
        });
      }
    });

    const outcome = await waitOn(bridge, state, { pollDelayMs: () => 1_000 });

    const total = (bridge.openTimes[3] ?? 0) - (bridge.openTimes[0] ?? 0);
    expect(statusOf(outcome)).toBe('settled:executed');
    expect(total).toBeLessThan(unit * (1 + 2 + 4));
  });

  it('stops streaming on revoked and returns the error that one read surfaces', async () => {
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
      void sleep(5).then(() => {
        stream.send(end('revoked'));
      });
    });
    let reads = 0;
    const outcome = await waitOn(bridge, { status: 'submitted', reads: 0 }, {
      read: () => {
        reads += 1;
        return Promise.resolve(reads === 1 ? ok({ status: 'submitted', reads }) : err(appError('credential_expired', 'revoked')));
      },
    });

    expect(statusOf(outcome)).toBe('settled:credential_expired');
    expect([bridge.openTimes.length, reads]).toEqual([1, 2]);
  });

  it('polls without reopening when the read after revoked still succeeds', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
      void sleep(5).then(() => {
        stream.send(end('revoked'));
      });
    });
    const outcome = await waitOn(bridge, state, {
      read: () => {
        state.reads += 1;
        return Promise.resolve(ok({ ...state, status: state.reads >= 4 ? 'executed' : 'submitted' }));
      },
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect([bridge.openTimes.length, state.reads]).toEqual([1, 4]);
  });
});

describe('live wait: a read that fails for a passing reason', () => {
  const transientSettled = (read: Result<State, AppError>): boolean => (read.ok ? read.value.status === 'executed' : !isTransientReadError(read.error));

  const scripted = (answers: Result<State, AppError>[], times: number[]) => (): Promise<Result<State, AppError>> => {
    times.push(Date.now());
    return Promise.resolve(answers.shift() ?? ok({ status: 'executed', reads: 0 }));
  };

  it('retries a read the restarting server refuses after a shutdown end and settles with the decision', async () => {
    const times: number[] = [];
    const bridge = fakeBridge((stream, index) => {
      stream.send(ready());
      if (index === 0) {
        void sleep(5).then(() => {
          stream.send(end('shutdown'));
        });
      }
    });

    const outcome = await waitOn(bridge, { status: 'submitted', reads: 0 }, {
      settled: transientSettled,
      read: scripted([ok({ status: 'submitted', reads: 1 }), err(networkError('/api/projects/x', '')), ok({ status: 'executed', reads: 3 })], times),
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(times).toHaveLength(3);
  });

  it('retries a rate-limited read after ready within two poll delays while only heartbeats arrive', async () => {
    const times: number[] = [];
    const pollDelayMs = 30;
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
      void (async () => {
        for (let beat = 0; beat < 60; beat += 1) {
          await sleep(10);
          stream.send(heartbeat);
        }
      })();
    });
    const started = Date.now();

    const outcome = await waitOn(bridge, { status: 'submitted', reads: 0 }, {
      settled: transientSettled,
      pollDelayMs: () => pollDelayMs,
      timeoutMs: 800,
      read: scripted([err(appError('rate_limited', 'slow down')), ok({ status: 'executed', reads: 2 })], times),
    });

    expect(statusOf(outcome)).toBe('settled:executed');
    expect(Date.now() - started).toBeLessThan(2 * pollDelayMs + 40);
    expect([times.length, bridge.openTimes.length]).toEqual([2, 1]);
  });

  it('keeps retrying with the poll backoff and returns the last transport error at the deadline', async () => {
    const times: number[] = [];
    const bridge = fakeBridge((stream) => {
      stream.send(ready());
      void (async () => {
        for (let beat = 0; beat < 30; beat += 1) {
          await sleep(10);
          stream.send(heartbeat);
        }
      })();
    });
    const failing = Array.from({ length: 100 }, () => err(networkError('/api/projects/x', '')));

    const outcome = await waitOn(bridge, { status: 'submitted', reads: 0 }, { settled: transientSettled, pollDelayMs: () => 20, timeoutMs: 150, read: scripted(failing, times) });

    expect(statusOf(outcome)).toBe('timed_out:internal');
    expect(times.length).toBeGreaterThan(3);
    expect(times.length).toBeLessThan(15);
  });
});

describe('live wait: limits', () => {
  it('times out with a last read when no decision comes, and closes the stream', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge((stream) => {
      stream.send(ready(60));
    });
    const started = Date.now();

    const outcome = await waitOn(bridge, state, { timeoutMs: 80 });

    expect(statusOf(outcome)).toBe('timed_out:submitted');
    expect(Date.now() - started).toBeGreaterThanOrEqual(75);
    expect([state.reads, bridge.streams[0]?.aborted()]).toEqual([2, true]);
  });

  it('reads once and opens nothing when the wait is already over', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge(() => undefined);

    expect(statusOf(await waitOn(bridge, state, { timeoutMs: 0 }))).toBe('timed_out:submitted');
    expect([bridge.openTimes.length, state.reads]).toEqual([0, 1]);
  });

  it('times out from the poll after a refusal', async () => {
    const state: State = { status: 'submitted', reads: 0 };
    const bridge = fakeBridge(() => undefined, () => refusal(404, 'not_found', { reason: 'events_disabled' }));

    expect(statusOf(await waitOn(bridge, state, { timeoutMs: 30 }))).toBe('timed_out:submitted');
    expect(state.reads).toBeGreaterThan(1);
  });

  it('ends with aborted and closes the stream when the caller aborts while streaming, polling or opening', async () => {
    const streaming = new AbortController();
    const streamingBridge = fakeBridge((stream) => {
      stream.send(ready());
      void sleep(5).then(() => {
        streaming.abort();
      });
    });
    const polling = new AbortController();
    const pollingBridge = fakeBridge(() => undefined, () => refusal(404, 'not_found', { reason: 'events_disabled' }));
    const opening = new AbortController();
    opening.abort();

    const outcomes = [
      await waitOn(streamingBridge, { status: 'submitted', reads: 0 }, { signal: streaming.signal }),
      await waitOn(pollingBridge, { status: 'submitted', reads: 0 }, {
        signal: polling.signal,
        pollDelayMs: () => {
          polling.abort();
          return 1_000;
        },
      }),
      await waitOn(fakeBridge(() => undefined), { status: 'submitted', reads: 0 }, { signal: opening.signal }),
    ];

    expect(outcomes.map(statusOf)).toEqual(['aborted', 'aborted', 'aborted']);
    expect(streamingBridge.streams[0]?.aborted()).toBe(true);
  });

  it('ends with aborted when the abort lands during a read or during the open', async () => {
    const duringRead = new AbortController();
    const duringOpen = new AbortController();
    const readBridge = fakeBridge((stream) => {
      stream.send(ready());
    });
    const openBridge = fakeBridge(() => undefined, () => {
      duringOpen.abort();
      return refusal(404, 'not_found', { reason: 'events_disabled' });
    });
    const pollingRead = new AbortController();
    const pollBridge = fakeBridge(() => undefined, () => refusal(404, 'not_found', { reason: 'events_disabled' }));
    const abortingRead = (controller: AbortController) => (): Promise<Result<State, AppError>> => {
      controller.abort();
      return Promise.resolve(ok({ status: 'submitted', reads: 1 }));
    };

    const outcomes = [
      await waitOn(readBridge, { status: 'submitted', reads: 0 }, { signal: duringRead.signal, read: abortingRead(duringRead) }),
      await waitOn(openBridge, { status: 'submitted', reads: 0 }, { signal: duringOpen.signal }),
      await waitOn(pollBridge, { status: 'submitted', reads: 0 }, { signal: pollingRead.signal, read: abortingRead(pollingRead) }),
    ];

    expect(outcomes.map(statusOf)).toEqual(['aborted', 'aborted', 'aborted']);
  });
});
