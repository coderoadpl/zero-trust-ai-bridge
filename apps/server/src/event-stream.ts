import { EVENT_STREAM_RESPONSE_HEADERS, encodeStreamEvent, streamEventSchema } from '#core/contract/index.js';
import type { EventStreamSink } from '#core/server/index.js';

const EVENT_STREAM_UNREAD_LIMIT_BYTES = 65_536;

interface EventStreamBody {
  sink: EventStreamSink;
  respond: (cancel: () => void) => Response;
}

export const eventStreamBody = (): EventStreamBody => {
  const encoder = new TextEncoder();
  let controller: ReadableStreamDefaultController<Uint8Array> | undefined;
  let finished = false;
  let cancelStream: () => void = () => undefined;
  const stream = new ReadableStream<Uint8Array>(
    {
      start: (started) => {
        controller = started;
      },
      cancel: () => {
        finished = true;
        cancelStream();
      },
    },
    { highWaterMark: EVENT_STREAM_UNREAD_LIMIT_BYTES, size: (chunk) => chunk.byteLength },
  );
  const sink: EventStreamSink = {
    write: (frame) => {
      if (finished || controller === undefined) return false;
      const parsed = streamEventSchema.safeParse(frame);
      if (!parsed.success) return true;
      controller.enqueue(encoder.encode(encodeStreamEvent(parsed.data)));
      if ((controller.desiredSize ?? 0) >= 0) return true;
      finished = true;
      controller.error(new Error('Event stream reader fell behind'));
      return false;
    },
    close: () => {
      if (finished || controller === undefined) return;
      finished = true;
      controller.close();
    },
  };
  return {
    sink,
    respond: (cancel) => {
      cancelStream = cancel;
      return new Response(stream, { status: 200, headers: EVENT_STREAM_RESPONSE_HEADERS });
    },
  };
};
