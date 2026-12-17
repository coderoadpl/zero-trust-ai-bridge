import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { EVENT_STREAM_CLIENT, type StreamEvent } from '#core/contract/index.js';
import { err, eventStreamCapReached, eventsDisabled, forbidden, ok, unauthorized, type AppError, type Result } from '#core/domain/index.js';

import { startLiveUpdates, type LiveMode, type OpenOwnerEvents, type StatusStreamEvent } from './live-updates.js';
import { fakeStream, type FakeStream } from './test/fake-stream.js';

const projectId = '11111111-1111-4111-8111-111111111111';
const releaseId = '55555555-5555-4555-8555-555555555551';
const credentialId = '33333333-3333-4333-8333-333333333333';

const ready = (heartbeatSeconds = 15): StreamEvent => ({ name: 'ready', data: { scope: 'owner', heartbeatSeconds, idleSeconds: 300 } });
const heartbeat: StreamEvent = { name: 'heartbeat', data: {} };
const projectEvent: StatusStreamEvent = { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } };
const releaseEvent: StatusStreamEvent = { name: 'release.status', data: { releaseId, credentialId, status: 'pending' } };
const end = (reason: 'idle' | 'shutdown' | 'revoked'): StreamEvent => ({ name: 'end', data: { reason } });

type Opened = Result<AsyncIterable<StreamEvent>, AppError>;

interface Harness {
  open: ReturnType<typeof vi.fn<OpenOwnerEvents>>;
  streams: FakeStream[];
  signals: AbortSignal[];
  modes: LiveMode[];
  reads: () => number;
  statusEvents: StatusStreamEvent[];
  notified: StatusStreamEvent[];
  visible: { value: boolean };
  start: () => ReturnType<typeof startLiveUpdates>;
}

const harness = (answers: (() => Promise<Opened>)[] = []): Harness => {
  const streams: FakeStream[] = [];
  const signals: AbortSignal[] = [];
  const modes: LiveMode[] = [];
  const statusEvents: StatusStreamEvent[] = [];
  const notified: StatusStreamEvent[] = [];
  const visible = { value: true };
  let reads = 0;
  const open = vi.fn<OpenOwnerEvents>((signal) => {
    signals.push(signal);
    const answer = answers.shift();
    if (answer !== undefined) return answer();
    const stream = fakeStream();
    streams.push(stream);
    return Promise.resolve(ok(stream.iterable));
  });
  return {
    open,
    streams,
    signals,
    modes,
    reads: () => reads,
    statusEvents,
    notified,
    visible,
    start: () =>
      startLiveUpdates({
        open,
        onStatusEvent: (event) => {
          statusEvents.push(event);
        },
        onNotify: (event) => {
          notified.push(event);
        },
        onReadAll: () => {
          reads += 1;
        },
        onMode: (mode) => {
          modes.push(mode);
        },
        isVisible: () => visible.value,
      }),
  };
};

const refusedWith = (error: AppError) => () => Promise.resolve<Opened>(err(error));

const tick = (ms = 0) => vi.advanceTimersByTimeAsync(ms);

const streamAt = (h: Harness, index: number): FakeStream => {
  const stream = h.streams[index];
  if (stream === undefined) throw new Error(`stream ${String(index)} was not opened`);
  return stream;
};

describe('owner event loop (PRD v5 §3.65)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('subscribes first, reads after ready, and hands every later status event on', async () => {
    const h = harness();
    const handle = h.start();
    await tick();

    expect(h.open).toHaveBeenCalledTimes(1);
    expect(h.reads()).toBe(0);
    expect(h.modes).toEqual(['polling']);

    streamAt(h, 0).push(ready());
    await tick();
    expect(h.modes).toEqual(['polling', 'live']);
    expect(h.reads()).toBe(1);

    streamAt(h, 0).push(projectEvent);
    streamAt(h, 0).push(heartbeat);
    streamAt(h, 0).push(releaseEvent);
    await tick();
    expect(h.statusEvents).toEqual([projectEvent, releaseEvent]);
    expect(h.reads()).toBe(1);

    handle.stop();
    await tick();
    expect(h.signals[0]?.aborted).toBe(true);
    expect(streamAt(h, 0).returned()).toBe(true);
  });

  it('reads nothing in a hidden tab, hands every status event to the notifier, and reads once when the tab becomes visible', async () => {
    const h = harness();
    h.visible.value = false;
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready());
    streamAt(h, 0).push(projectEvent);
    streamAt(h, 0).push(releaseEvent);
    await tick();
    streamAt(h, 0).push(end('idle'));
    await tick();
    streamAt(h, 1).push(ready());
    await tick();

    expect(h.modes).toEqual(['polling', 'live']);
    expect(h.reads()).toBe(0);
    expect(h.statusEvents).toEqual([]);
    expect(h.notified).toEqual([projectEvent, releaseEvent]);

    h.visible.value = true;
    handle.becameVisible();
    handle.becameVisible();
    expect(h.reads()).toBe(1);
    streamAt(h, 1).push(projectEvent);
    await tick();
    expect(h.statusEvents).toEqual([projectEvent]);
    expect(h.notified).toEqual([projectEvent, releaseEvent, projectEvent]);
    handle.stop();
  });

  it('defers the read after a revoked end in a hidden tab until it becomes visible', async () => {
    const h = harness();
    h.visible.value = false;
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready());
    await tick();
    streamAt(h, 0).push(end('revoked'));
    await tick();
    expect(h.reads()).toBe(0);

    h.visible.value = true;
    handle.becameVisible();
    expect(h.reads()).toBe(1);
    handle.stop();
  });

  it('polls every 15 s while visible and keeps polling until reload after events_disabled', async () => {
    const h = harness([refusedWith(eventsDisabled())]);
    const handle = h.start();
    await tick();

    await tick(EVENT_STREAM_CLIENT.fallbackPollSeconds * 1_000 - 1);
    expect(h.reads()).toBe(0);
    await tick(1);
    expect(h.reads()).toBe(1);

    h.visible.value = false;
    await tick(60_000);
    expect(h.reads()).toBe(1);

    h.visible.value = true;
    handle.becameVisible();
    expect(h.reads()).toBe(2);
    await tick(600_000);
    expect(h.open).toHaveBeenCalledTimes(1);
    expect(h.modes).toEqual(['polling']);
    handle.stop();
  });

  it('retries after 60 s on event_stream_cap and on any other refusal', async () => {
    const h = harness([refusedWith(eventStreamCapReached('credential', 4)), refusedWith(forbidden('Owner routes require a loopback peer'))]);
    const handle = h.start();
    await tick();

    await tick(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds * 1_000 - 1);
    expect(h.open).toHaveBeenCalledTimes(1);
    await tick(1);
    expect(h.open).toHaveBeenCalledTimes(2);
    await tick(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds * 1_000);
    expect(h.open).toHaveBeenCalledTimes(3);

    streamAt(h, 0).push(ready());
    await tick();
    expect(h.modes).toEqual(['polling', 'live']);
    handle.stop();
  });

  it('reopens at once on an idle end without leaving live mode', async () => {
    const h = harness();
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready());
    await tick();

    streamAt(h, 0).push(end('idle'));
    await tick();
    expect(h.open).toHaveBeenCalledTimes(2);
    expect(h.modes).toEqual(['polling', 'live']);

    streamAt(h, 1).push(ready());
    await tick();
    expect(h.reads()).toBe(2);
    handle.stop();
  });

  it('falls back to polling and reopens with a doubling delay after a shutdown end or a drop', async () => {
    const h = harness();
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready());
    await tick();

    streamAt(h, 0).push(end('shutdown'));
    await tick();
    expect(h.modes.at(-1)).toBe('polling');
    await tick(999);
    expect(h.open).toHaveBeenCalledTimes(1);
    await tick(1);
    expect(h.open).toHaveBeenCalledTimes(2);

    streamAt(h, 1).close();
    await tick(1_999);
    expect(h.open).toHaveBeenCalledTimes(2);
    await tick(1);
    expect(h.open).toHaveBeenCalledTimes(3);

    streamAt(h, 2).fail();
    await tick(4_000);
    expect(h.open).toHaveBeenCalledTimes(4);

    streamAt(h, 3).push(ready());
    await tick();
    streamAt(h, 3).close();
    await tick(1_000);
    expect(h.open).toHaveBeenCalledTimes(5);
    handle.stop();
  });

  it('stops streaming on a revoked end and makes one read that surfaces the auth error', async () => {
    const h = harness();
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready());
    await tick();

    streamAt(h, 0).push(end('revoked'));
    await tick();
    expect(h.reads()).toBe(2);
    expect(h.modes.at(-1)).toBe('polling');
    await tick(300_000);
    expect(h.open).toHaveBeenCalledTimes(1);
    handle.stop();
  });

  it('falls back when ready does not arrive within 10 s, whether the open or the first frame stalls', async () => {
    const h = harness([() => new Promise<Opened>(() => undefined)]);
    const handle = h.start();
    await tick(EVENT_STREAM_CLIENT.readyTimeoutSeconds * 1_000);
    await tick(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds * 1_000);
    expect(h.open).toHaveBeenCalledTimes(2);

    await tick(EVENT_STREAM_CLIENT.readyTimeoutSeconds * 1_000 - 1);
    expect(h.signals[1]?.aborted).toBe(false);
    await tick(1);
    expect(h.signals[1]?.aborted).toBe(true);
    expect(h.modes).toEqual(['polling']);
    await tick(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds * 1_000);
    expect(h.open).toHaveBeenCalledTimes(3);
    handle.stop();
  });

  it('keeps a stream with heartbeats and drops a silent one after three heartbeat periods', async () => {
    const h = harness();
    const handle = h.start();
    await tick();
    streamAt(h, 0).push(ready(5));
    await tick();

    for (let beat = 0; beat < 10; beat += 1) {
      await tick(14_000);
      streamAt(h, 0).push(heartbeat);
    }
    expect(h.modes).toEqual(['polling', 'live']);

    await tick(EVENT_STREAM_CLIENT.silenceHeartbeats * 5_000);
    expect(h.modes).toEqual(['polling', 'live', 'polling']);
    expect(h.signals[0]?.aborted).toBe(true);
    await tick(EVENT_STREAM_CLIENT.retryAfterRefusalSeconds * 1_000);
    expect(h.open).toHaveBeenCalledTimes(2);
    handle.stop();
  });

  it('treats a rejected open as a drop and reads on becoming visible only while polling', async () => {
    const h = harness([() => Promise.reject(new Error('boom'))]);
    const handle = h.start();
    await tick();
    handle.becameVisible();
    expect(h.reads()).toBe(1);

    await tick(1_000);
    expect(h.open).toHaveBeenCalledTimes(2);
    streamAt(h, 0).push(ready());
    await tick();
    handle.becameVisible();
    expect(h.reads()).toBe(2);
    handle.stop();
  });

  it('does nothing more once stopped, whatever the open answers later', async () => {
    let answer: (opened: Opened) => void = () => undefined;
    const h = harness([() => new Promise<Opened>((resolve) => (answer = resolve)), refusedWith(unauthorized('Owner session expired'))]);
    const handle = h.start();
    handle.stop();
    answer(err(eventsDisabled()));
    await tick(600_000);
    handle.becameVisible();

    expect(h.open).toHaveBeenCalledTimes(1);
    expect(h.reads()).toBe(0);
    expect(h.modes).toEqual(['polling']);
  });

  it('stops at once when a status event handler ends the updates', async () => {
    const stream = fakeStream();
    let handle: ReturnType<typeof startLiveUpdates> | null = null;
    const seen: StatusStreamEvent[] = [];
    handle = startLiveUpdates({
      open: () => Promise.resolve(ok(stream.iterable)),
      onStatusEvent: (event) => {
        seen.push(event);
        handle?.stop();
      },
      onNotify: (event) => {
        seen.push(event);
      },
      onReadAll: () => undefined,
      onMode: () => undefined,
      isVisible: () => true,
    });
    await tick();
    stream.push(ready());
    stream.push(projectEvent);
    stream.push(releaseEvent);
    await tick(120_000);

    expect(seen).toEqual([projectEvent]);
    expect(stream.returned()).toBe(true);
  });

  it('stops while a reconnect waits and while a frame is awaited', async () => {
    const waiting = harness([refusedWith(eventStreamCapReached('server', 64))]);
    const first = waiting.start();
    await tick();
    first.stop();
    await tick(120_000);
    expect(waiting.open).toHaveBeenCalledTimes(1);

    const reading = harness();
    const second = reading.start();
    await tick();
    streamAt(reading, 0).push(ready());
    await tick();
    second.stop();
    await tick(120_000);
    expect(reading.open).toHaveBeenCalledTimes(1);
    expect(reading.signals[0]?.aborted).toBe(true);
  });
});
