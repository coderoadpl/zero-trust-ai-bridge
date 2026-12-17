import { describe, expect, it, vi } from 'vitest';

import { projectStatusEvent, type StatusEvent } from '#core/domain/index.js';
import type { EventStreamSubscriber } from '#core/server/index.js';

import { createInProcessEventBus, intervalTimer } from './in-process.js';

const event = projectStatusEvent({ id: '00000000-0000-4000-8000-000000000003', credentialId: '00000000-0000-4000-8000-000000000001', status: 'approved' });

const subscriber = (principal: string, overrides: Partial<EventStreamSubscriber> = {}) => {
  const delivered: StatusEvent[] = [];
  let shutdowns = 0;
  return {
    delivered,
    shutdowns: () => shutdowns,
    subscriber: {
      principal,
      deliver: (published: StatusEvent) => {
        delivered.push(published);
      },
      shutdown: () => {
        shutdowns += 1;
      },
      ...overrides,
    },
  };
};

describe('the in-process event bus', () => {
  it('delivers each published event to every open subscription and stops after close', () => {
    const bus = createInProcessEventBus();
    const first = subscriber('credential:a');
    const second = subscriber('credential:b');
    const firstSubscription = bus.subscribe(first.subscriber);
    bus.subscribe(second.subscriber);
    bus.publish(event);
    firstSubscription.close();
    bus.publish(event);

    expect(first.delivered).toEqual([event]);
    expect(second.delivered).toEqual([event, event]);
  });

  it('counts open streams per principal and in the process', () => {
    const bus = createInProcessEventBus();
    bus.subscribe(subscriber('credential:a').subscriber);
    const closing = bus.subscribe(subscriber('credential:a').subscriber);
    bus.subscribe(subscriber('owner').subscriber);

    expect(bus.openStreams('credential:a')).toEqual({ openForPrincipal: 2, openInProcess: 3 });
    closing.close();
    expect(bus.openStreams('credential:a')).toEqual({ openForPrincipal: 1, openInProcess: 2 });
    expect(bus.openStreams('credential:z')).toEqual({ openForPrincipal: 0, openInProcess: 2 });
  });

  it('never lets a failing subscriber fail the publish or reach the others, and drops it', () => {
    const bus = createInProcessEventBus();
    const healthy = subscriber('credential:b');
    bus.subscribe(
      subscriber('credential:a', {
        deliver: () => {
          throw new Error('broken socket');
        },
      }).subscriber,
    );
    bus.subscribe(healthy.subscriber);

    expect(() => {
      bus.publish(event);
    }).not.toThrow();
    expect(healthy.delivered).toEqual([event]);
    expect(bus.openStreams('credential:a')).toEqual({ openForPrincipal: 0, openInProcess: 1 });
  });

  it('tells every subscriber to shut down once and forgets them', () => {
    const bus = createInProcessEventBus();
    const first = subscriber('credential:a');
    const failing = subscriber('owner', {
      shutdown: () => {
        throw new Error('already gone');
      },
    });
    bus.subscribe(failing.subscriber);
    bus.subscribe(first.subscriber);
    bus.shutdown();
    bus.publish(event);

    expect(first.shutdowns()).toBe(1);
    expect(first.delivered).toEqual([]);
    expect(bus.openStreams('owner')).toEqual({ openForPrincipal: 0, openInProcess: 0 });
  });
});

describe('the interval timer', () => {
  it('ticks every period until cancelled', () => {
    vi.useFakeTimers();
    try {
      let ticks = 0;
      const handle = intervalTimer.every(1000, () => {
        ticks += 1;
      });
      vi.advanceTimersByTime(3000);
      handle.cancel();
      vi.advanceTimersByTime(3000);
      expect(ticks).toBe(3);
    } finally {
      vi.useRealTimers();
    }
  });
});
