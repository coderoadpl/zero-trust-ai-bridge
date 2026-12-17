import { EVENT_STREAM_CONTENT_TYPE, createStreamDecoder, looseEnvelopeSchema, type StreamEvent } from '#core/contract/index.js';
import { err, internal, ok, type AppError, type Result } from '#core/domain/index.js';

import { networkError } from './transport.js';

interface EventStreamClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  redirect?: RequestRedirect;
  headers?: () => Record<string, string>;
}

async function* streamFrames(body: ReadableStream<Uint8Array>): AsyncGenerator<StreamEvent, void, undefined> {
  const reader = body.getReader();
  const text = new TextDecoder();
  const decoder = createStreamDecoder();
  try {
    for (;;) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try {
        chunk = await reader.read();
      } catch {
        return;
      }
      if (chunk.done) return;
      const decoded = decoder.push(text.decode(chunk.value, { stream: true }));
      yield* decoded.events;
      if (decoded.refused !== null) return;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

const isEventStream = (response: Response): boolean =>
  response.ok && (response.headers.get('content-type') ?? '').toLowerCase().startsWith(EVENT_STREAM_CONTENT_TYPE);

const refusalOf = async (response: Response, path: string): Promise<AppError> => {
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    return internal(`Response from ${path} is not an event stream (HTTP ${String(response.status)})`);
  }
  const envelope = looseEnvelopeSchema.safeParse(payload);
  return envelope.success && !envelope.data.ok ? envelope.data.error : internal(`Response from ${path} is not an event stream (HTTP ${String(response.status)})`);
};

export const openEventStream = async (
  options: EventStreamClientOptions,
  path: string,
  signal?: AbortSignal,
): Promise<Result<AsyncIterable<StreamEvent>, AppError>> => {
  const fetchImpl = options.fetchImpl ?? fetch;
  let response: Response;
  try {
    response = await fetchImpl(`${options.baseUrl}${path}`, {
      method: 'GET',
      credentials: 'same-origin',
      ...(options.redirect === undefined ? {} : { redirect: options.redirect }),
      headers: { ...options.headers?.(), accept: EVENT_STREAM_CONTENT_TYPE },
      signal: signal ?? null,
    });
  } catch {
    return err(networkError(path, options.baseUrl));
  }
  if (isEventStream(response) && response.body !== null) return ok(streamFrames(response.body));
  return err(await refusalOf(response, path));
};
