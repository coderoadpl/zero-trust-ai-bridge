import type { StatusEvent } from '#core/domain/index.js';
import type { StatusEventPublisher } from '#core/server/index.js';

export const noStatusEvents: StatusEventPublisher = { publish: () => undefined };

const publishCommitted = (events: StatusEventPublisher, changed: readonly StatusEvent[]): void => {
  for (const event of changed) {
    try {
      events.publish(event);
    } catch {
      continue;
    }
  }
};

export const afterCommit = async <Output>(events: StatusEventPublisher, run: (changed: StatusEvent[]) => Promise<Output>): Promise<Output> => {
  const changed: StatusEvent[] = [];
  const output = await run(changed);
  publishCommitted(events, changed);
  return output;
};
