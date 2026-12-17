import { z } from 'zod';

import {
  EVENT_STREAM_END_REASONS,
  EVENT_STREAM_SCOPES,
  ProjectStatusEventDataSchema,
  ReleaseStatusEventDataSchema,
  err,
  internal,
  ok,
  type AppError,
  type EventStreamEndReason,
  type Result,
} from '#core/domain/index.js';

const streamReadyDataSchema = z.strictObject({
  scope: z.enum(EVENT_STREAM_SCOPES),
  heartbeatSeconds: z.number().int().positive(),
  idleSeconds: z.number().int().positive(),
});

const streamEndDataSchema = z.strictObject({ reason: z.enum(EVENT_STREAM_END_REASONS) });

export const streamEventSchema = z.discriminatedUnion('name', [
  z.strictObject({ name: z.literal('ready'), data: streamReadyDataSchema }),
  z.strictObject({ name: z.literal('heartbeat'), data: z.strictObject({}) }),
  z.strictObject({ name: z.literal('project.status'), data: ProjectStatusEventDataSchema }),
  z.strictObject({ name: z.literal('release.status'), data: ReleaseStatusEventDataSchema }),
  z.strictObject({ name: z.literal('end'), data: streamEndDataSchema }),
]);

export type StreamEvent = z.output<typeof streamEventSchema>;

type StreamEventName = StreamEvent['name'];

export const STREAM_EVENT_NAMES = ['ready', 'heartbeat', 'project.status', 'release.status', 'end'] as const satisfies readonly StreamEventName[];

export const STREAM_MAX_FRAME_CHARS = 65_536;

export const EVENT_STREAM_CONTENT_TYPE = 'text/event-stream';

export const EVENT_STREAM_RESPONSE_HEADERS = {
  'content-type': `${EVENT_STREAM_CONTENT_TYPE}; charset=utf-8`,
  'cache-control': 'no-store',
  'x-accel-buffering': 'no',
} as const;

export const EVENT_STREAM_CLIENT = {
  readyTimeoutSeconds: 10,
  silenceHeartbeats: 3,
  fallbackPollSeconds: 15,
  retryAfterRefusalSeconds: 60,
  reconnectBaseMs: 1_000,
  reconnectMaxMs: 30_000,
} as const;

export const EVENT_STREAM_RECONNECT_BY_END_REASON = {
  idle: 'reopen_now',
  shutdown: 'reopen_after_delay',
  revoked: 'stop',
} as const satisfies Record<EventStreamEndReason, 'reopen_now' | 'reopen_after_delay' | 'stop'>;

export const reconnectDelayMs = (attempt: number): number =>
  Math.min(EVENT_STREAM_CLIENT.reconnectMaxMs, EVENT_STREAM_CLIENT.reconnectBaseMs * 2 ** Math.max(0, Math.floor(attempt)));

const eventStreamRefusalDetailsSchema = z.discriminatedUnion('reason', [
  z.looseObject({ reason: z.literal('events_disabled') }),
  z.looseObject({ reason: z.literal('event_stream_cap'), scope: z.enum(['credential', 'server']), limit: z.number().int().positive() }),
  z.looseObject({ reason: z.literal('kill_switch') }),
]);

type EventStreamRefusalReason = z.output<typeof eventStreamRefusalDetailsSchema>['reason'];

export const eventStreamRefusalReason = (error: AppError): EventStreamRefusalReason | null =>
  eventStreamRefusalDetailsSchema.safeParse(error.details).data?.reason ?? null;

export const encodeStreamEvent = (event: StreamEvent): string => `event: ${event.name}\ndata: ${JSON.stringify(event.data)}\n\n`;

interface StreamDecoded {
  events: readonly StreamEvent[];
  refused: AppError | null;
}

interface StreamDecoder {
  push: (chunk: string) => StreamDecoded;
}

const knownEventNames: ReadonlySet<string> = new Set(STREAM_EVENT_NAMES);

const frameRefused = (): AppError => internal('Event stream frame does not match the contract');

interface PendingFrame {
  name: string | null;
  data: string[];
  chars: number;
}

const emptyFrame = (): PendingFrame => ({ name: null, data: [], chars: 0 });

const parsedFrame = (frame: PendingFrame): Result<StreamEvent | null, AppError> => {
  if (frame.data.length === 0 || frame.name === null || !knownEventNames.has(frame.name)) return ok(null);
  let data: unknown;
  try {
    data = JSON.parse(frame.data.join('\n'));
  } catch {
    return err(frameRefused());
  }
  const event = streamEventSchema.safeParse({ name: frame.name, data });
  return event.success ? ok(event.data) : err(frameRefused());
};

const fieldOf = (line: string): { field: string; value: string } => {
  const colon = line.indexOf(':');
  if (colon === -1) return { field: line, value: '' };
  const value = line.slice(colon + 1);
  return { field: line.slice(0, colon), value: value.startsWith(' ') ? value.slice(1) : value };
};

export const createStreamDecoder = (): StreamDecoder => {
  let buffer = '';
  let started = false;
  let frame = emptyFrame();
  let failed = false;
  let lineFeedMayFollow = false;

  const line = (text: string): Result<StreamEvent | null, AppError> => {
    if (text === '') {
      const done = parsedFrame(frame);
      frame = emptyFrame();
      return done;
    }
    frame.chars += text.length;
    if (frame.chars > STREAM_MAX_FRAME_CHARS) return err(frameRefused());
    if (text.startsWith(':')) return ok(null);
    const { field, value } = fieldOf(text);
    if (field === 'event') frame.name = value;
    if (field === 'data') frame.data.push(value);
    return ok(null);
  };

  return {
    push: (chunk) => {
      if (failed) return { events: [], refused: frameRefused() };
      buffer += lineFeedMayFollow && chunk.startsWith('\n') ? chunk.slice(1) : chunk;
      if (chunk.length > 0) lineFeedMayFollow = false;
      if (!started && buffer.length > 0) {
        started = true;
        if (buffer.startsWith('\uFEFF')) buffer = buffer.slice(1);
      }
      const events: StreamEvent[] = [];
      for (;;) {
        const end = buffer.search(/[\r\n]/u);
        if (end === -1) break;
        const breakLength = buffer.startsWith('\r\n', end) ? 2 : 1;
        lineFeedMayFollow = buffer[end] === '\r' && end === buffer.length - 1;
        const result = line(buffer.slice(0, end));
        buffer = buffer.slice(end + breakLength);
        if (!result.ok) {
          failed = true;
          return { events, refused: result.error };
        }
        if (result.value !== null) events.push(result.value);
      }
      if (frame.chars + buffer.length > STREAM_MAX_FRAME_CHARS) {
        failed = true;
        return { events, refused: frameRefused() };
      }
      return { events, refused: null };
    },
  };
};
