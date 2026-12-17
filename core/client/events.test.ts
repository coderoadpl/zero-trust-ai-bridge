import { describe, expect, it, vi } from 'vitest';

import { EVENT_STREAM_RESPONSE_HEADERS, encodeStreamEvent, type StreamEvent } from '#core/contract/index.js';

import { createApiClient } from './http.js';

const credentialId = '00000000-0000-4000-8000-000000000013';
const projectId = '00000000-0000-4000-8000-000000000011';
const frames: readonly StreamEvent[] = [
  { name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 300 } },
  { name: 'project.status', data: { projectId, credentialId, status: 'approved' } },
  { name: 'end', data: { reason: 'idle' } },
];

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

const streamOf = (chunks: readonly Uint8Array[], failAfter = false, onCancel?: () => void): ReadableStream<Uint8Array> => {
  let index = 0;
  return new ReadableStream<Uint8Array>({
    pull: (controller) => {
      const chunk = chunks[index++];
      if (chunk !== undefined) controller.enqueue(chunk);
      else if (failAfter) controller.error(new Error('socket reset'));
      else controller.close();
    },
    cancel: () => {
      onCancel?.();
    },
  });
};

interface Seen {
  url: string;
  init: RequestInit | undefined;
}

const clientFor = (response: () => Response, seen: Seen[] = []) =>
  createApiClient({
    baseUrl: 'http://127.0.0.1:47310/ztab',
    headers: () => ({ authorization: 'Bearer token' }),
    fetchImpl: (input, init) => {
      seen.push({ url: typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, init });
      return Promise.resolve(response());
    },
  });

const collected = async (iterable: AsyncIterable<StreamEvent>): Promise<StreamEvent[]> => {
  const events: StreamEvent[] = [];
  for await (const event of iterable) events.push(event);
  return events;
};

describe('event stream transport', () => {
  it('applies the configured redirect mode to event streams', async () => {
    const fetchImpl = vi.fn<typeof fetch>(() => Promise.resolve(new Response(streamOf([]), { headers: EVENT_STREAM_RESPONSE_HEADERS })));
    const options = { baseUrl: 'http://127.0.0.1:47311', fetchImpl, redirect: 'error' } as const;
    const result = await createApiClient(options).ownerEvents();
    if (!result.ok) throw new Error('stream refused');
    await expect(collected(result.value)).resolves.toEqual([]);
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith('http://127.0.0.1:47311/api/owner/events', expect.objectContaining({ redirect: 'error' }));
  });

  it('opens the agent and owner paths under the base path with the caller headers and yields decoded frames split across chunks', async () => {
    const wire = bytes(frames.map(encodeStreamEvent).join(''));
    const seen: Seen[] = [];
    const client = clientFor(() => new Response(streamOf([wire.slice(0, 7), wire.slice(7, 90), wire.slice(90)]), { headers: EVENT_STREAM_RESPONSE_HEADERS }), seen);

    const agent = await client.agentEvents();
    const owner = await client.ownerEvents();
    if (!agent.ok || !owner.ok) throw new Error('stream refused');

    expect(await collected(agent.value)).toEqual(frames);
    expect(await collected(owner.value)).toEqual(frames);
    expect(seen.map((entry) => [entry.url, entry.init?.method, entry.init?.headers])).toEqual([
      ['http://127.0.0.1:47310/ztab/api/events', 'GET', { authorization: 'Bearer token', accept: 'text/event-stream' }],
      ['http://127.0.0.1:47310/ztab/api/owner/events', 'GET', { authorization: 'Bearer token', accept: 'text/event-stream' }],
    ]);
  });

  it('returns the AppError of an error envelope, so the caller can fall back by reason', async () => {
    const client = clientFor(() =>
      Response.json({ ok: false, error: { code: 'not_found', message: 'off', details: { reason: 'events_disabled' } } }, { status: 404 }),
    );

    expect(await client.agentEvents()).toEqual({ ok: false, error: { code: 'not_found', message: 'off', details: { reason: 'events_disabled' } } });
  });

  it('refuses an answer that is neither a stream nor an error envelope as internal', async () => {
    const plain = await clientFor(() => new Response('<html></html>', { headers: { 'content-type': 'text/html' } })).agentEvents();
    const okEnvelope = await clientFor(() => Response.json({ ok: true, data: {} })).agentEvents();
    const wrongStatus = await clientFor(() => new Response(streamOf([]), { status: 502, headers: EVENT_STREAM_RESPONSE_HEADERS })).agentEvents();

    expect([plain, okEnvelope, wrongStatus].map((result) => (result.ok ? 'ok' : result.error.code))).toEqual(['internal', 'internal', 'internal']);
  });

  it('reports a network failure as internal with a remedy', async () => {
    const client = createApiClient({ baseUrl: '', fetchImpl: () => Promise.reject(new Error('refused')) });

    expect(await client.ownerEvents()).toMatchObject({ ok: false, error: { code: 'internal', details: { reason: 'bridge_unreachable', remedy: 'check that the bridge is running at this origin' } } });
  });

  it('ends without throwing on a dropped connection and on a malformed frame, after the frames that arrived whole', async () => {
    const first = frames[0] ?? { name: 'heartbeat', data: {} };
    const dropped = await clientFor(() => new Response(streamOf([bytes(encodeStreamEvent(first))], true), { headers: EVENT_STREAM_RESPONSE_HEADERS })).agentEvents();
    const malformed = await clientFor(
      () => new Response(streamOf([bytes(`${encodeStreamEvent(first)}event: end\ndata: {"reason":"bored"}\n\n${encodeStreamEvent(first)}`)]), { headers: EVENT_STREAM_RESPONSE_HEADERS }),
    ).agentEvents();
    if (!dropped.ok || !malformed.ok) throw new Error('stream refused');

    expect(await collected(dropped.value)).toEqual([first]);
    expect(await collected(malformed.value)).toEqual([first]);
  });

  it('cancels the body when the caller stops reading', async () => {
    let cancelled = 0;
    const wire = bytes(frames.map(encodeStreamEvent).join(''));
    const opened = await clientFor(() => new Response(streamOf([wire, wire], false, () => {
      cancelled += 1;
    }), { headers: EVENT_STREAM_RESPONSE_HEADERS })).agentEvents();
    if (!opened.ok) throw new Error('stream refused');

    for await (const event of opened.value) if (event.name === 'ready') break;

    expect(cancelled).toBe(1);
  });
});
