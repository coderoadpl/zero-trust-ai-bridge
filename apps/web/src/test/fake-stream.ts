import type { StreamEvent } from '#core/contract/index.js';

export interface FakeStream {
  iterable: AsyncIterable<StreamEvent>;
  push: (event: StreamEvent) => void;
  close: () => void;
  fail: () => void;
  returned: () => boolean;
}

export const fakeStream = (): FakeStream => {
  const queue: StreamEvent[] = [];
  let waiter: { resolve: (result: IteratorResult<StreamEvent>) => void; reject: (error: Error) => void } | null = null;
  let closed = false;
  let returned = false;
  const flush = () => {
    if (waiter === null) return;
    const next = queue.shift();
    if (next === undefined && !closed) return;
    const { resolve } = waiter;
    waiter = null;
    resolve(next === undefined ? { done: true, value: undefined } : { done: false, value: next });
  };
  return {
    iterable: {
      [Symbol.asyncIterator]: () => ({
        next: () =>
          new Promise<IteratorResult<StreamEvent>>((resolve, reject) => {
            waiter = { resolve, reject };
            flush();
          }),
        return: () => {
          returned = true;
          return Promise.resolve({ done: true, value: undefined });
        },
      }),
    },
    push: (event) => {
      queue.push(event);
      flush();
    },
    close: () => {
      closed = true;
      flush();
    },
    fail: () => {
      const current = waiter;
      waiter = null;
      current?.reject(new Error('socket reset'));
    },
    returned: () => returned,
  };
};
