import type { EventBusPort, EventStreamSubscriber, TimerPort } from '#core/server/index.js';

export const createInProcessEventBus = (): EventBusPort => {
  const subscribers = new Set<EventStreamSubscriber>();
  const each = (run: (subscriber: EventStreamSubscriber) => void): void => {
    for (const subscriber of [...subscribers]) {
      try {
        run(subscriber);
      } catch {
        subscribers.delete(subscriber);
      }
    }
  };
  return {
    publish: (event) => {
      each((subscriber) => {
        subscriber.deliver(event);
      });
    },
    openStreams: (principal) => ({
      openForPrincipal: [...subscribers].filter((subscriber) => subscriber.principal === principal).length,
      openInProcess: subscribers.size,
    }),
    subscribe: (subscriber) => {
      subscribers.add(subscriber);
      return {
        close: () => {
          subscribers.delete(subscriber);
        },
      };
    },
    shutdown: () => {
      each((subscriber) => {
        subscriber.shutdown();
      });
      subscribers.clear();
    },
  };
};

export const intervalTimer: TimerPort = {
  every: (milliseconds, tick) => {
    const handle = setInterval(tick, milliseconds);
    handle.unref();
    return {
      cancel: () => {
        clearInterval(handle);
      },
    };
  },
};
