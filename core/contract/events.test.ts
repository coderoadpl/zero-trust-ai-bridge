import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { appError } from '#core/domain/index.js';

import {
  EVENT_STREAM_CLIENT,
  EVENT_STREAM_RECONNECT_BY_END_REASON,
  EVENT_STREAM_RESPONSE_HEADERS,
  STREAM_EVENT_NAMES,
  STREAM_MAX_FRAME_CHARS,
  createStreamDecoder,
  encodeStreamEvent,
  eventStreamRefusalReason,
  reconnectDelayMs,
  streamEventSchema,
  type StreamEvent,
} from './events.js';
import { API_ROUTE_DOCS, API_ROUTES, apiRouteCallers } from './routes.js';

const projectId = '00000000-0000-4000-8000-000000000011';
const releaseId = '00000000-0000-4000-8000-000000000012';
const credentialId = '00000000-0000-4000-8000-000000000013';

const everyEvent: readonly StreamEvent[] = [
  { name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 300 } },
  { name: 'heartbeat', data: {} },
  { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } },
  { name: 'release.status', data: { releaseId, credentialId, status: 'pending' } },
  { name: 'end', data: { reason: 'revoked' } },
];

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

const decodedAll = (chunks: readonly string[]) => {
  const decoder = createStreamDecoder();
  const events: StreamEvent[] = [];
  for (const chunk of chunks) {
    const result = decoder.push(chunk);
    events.push(...result.events);
    if (result.refused !== null) return { ok: false, events, error: result.refused } as const;
  }
  return { ok: true, value: events } as const;
};

describe('stream event schema', () => {
  it('covers exactly the five frame names of PRD v5 §3.63', () => {
    expect(everyEvent.map((event) => event.name)).toEqual([...STREAM_EVENT_NAMES]);
    for (const event of everyEvent) expect(streamEventSchema.parse(event)).toEqual(event);
  });

  it('carries ids, statuses and stream control only: no input, note, name, claim, response or value', () => {
    const allowed = new Set(['name', 'data', 'scope', 'heartbeatSeconds', 'idleSeconds', 'projectId', 'releaseId', 'credentialId', 'status', 'reason']);
    const names = propertyNames(z.toJSONSchema(streamEventSchema, { io: 'output' }));

    expect(names.filter((name) => !allowed.has(name))).toEqual([]);
    for (const extra of [{ note: 'planted' }, { input: {} }, { value: 'planted-secret-value-0123' }, { claim: {} }, { name: 'project name' }]) {
      expect(streamEventSchema.safeParse({ name: 'project.status', data: { projectId, credentialId, status: 'submitted', ...extra } }).success).toBe(false);
    }
    expect(streamEventSchema.safeParse({ name: 'heartbeat', data: { at: 'now' } }).success).toBe(false);
    expect(streamEventSchema.safeParse({ name: 'project.status', data: { projectId, credentialId, status: 'unknown' } }).success).toBe(false);
  });
});

describe('encodeStreamEvent', () => {
  it('writes the event and one data line, without id or retry', () => {
    expect(encodeStreamEvent({ name: 'heartbeat', data: {} })).toBe('event: heartbeat\ndata: {}\n\n');
    expect(encodeStreamEvent(everyEvent[2] ?? { name: 'heartbeat', data: {} })).toBe(
      `event: project.status\ndata: {"projectId":"${projectId}","credentialId":"${credentialId}","status":"submitted"}\n\n`,
    );
  });
});

describe('createStreamDecoder', () => {
  const wire = everyEvent.map(encodeStreamEvent).join('');

  it('round-trips every frame, in one chunk and split at every character', () => {
    expect(decodedAll([wire])).toEqual({ ok: true, value: everyEvent });
    expect(decodedAll(Array.from({ length: wire.length }, (_, index) => wire.charAt(index)))).toEqual({ ok: true, value: everyEvent });
  });

  it('accepts CRLF and CR line ends, a CRLF split across chunks, a leading BOM and several data lines', () => {
    const crlf = wire.replaceAll('\n', '\r\n');
    expect(decodedAll([crlf])).toEqual({ ok: true, value: everyEvent });
    expect(decodedAll([wire.replaceAll('\n', '\r')])).toEqual({ ok: true, value: everyEvent });
    const splitAt = crlf.indexOf('\r\n') + 1;
    expect(decodedAll([crlf.slice(0, splitAt), crlf.slice(splitAt)])).toEqual({ ok: true, value: everyEvent });
    expect(decodedAll([`\uFEFF${wire}`])).toEqual({ ok: true, value: everyEvent });
    expect(decodedAll(['event: end\ndata: {"reason":\ndata: "idle"}\n\n'])).toEqual({ ok: true, value: [{ name: 'end', data: { reason: 'idle' } }] });
  });

  it('ignores comments, id, retry, unknown fields, unknown event names and frames without data', () => {
    const noise = ': keep-alive\nid: 7\nretry: 10\nfoo: bar\n\nevent: message\ndata: {}\n\ndata: {"no":"name"}\n\nevent: heartbeat\n\n';
    expect(decodedAll([noise, wire])).toEqual({ ok: true, value: everyEvent });
  });

  it('refuses a known frame whose data is not JSON or breaks its schema, and stays refused', () => {
    const decoder = createStreamDecoder();
    expect(decoder.push(`${wire}event: heartbeat\ndata: {nope\n\n${wire}`)).toMatchObject({ events: everyEvent, refused: { code: 'internal' } });
    expect(decoder.push(wire)).toMatchObject({ events: [], refused: { code: 'internal' } });
    expect(decodedAll(['event: end\ndata: {"reason":"bored"}\n\n'])).toMatchObject({ ok: false, error: { code: 'internal' } });
  });

  it('refuses a frame over the size bound, complete or still arriving', () => {
    const long = 'x'.repeat(STREAM_MAX_FRAME_CHARS);
    expect(decodedAll([`event: heartbeat\ndata: ${long}\n\n`])).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(decodedAll([`data: ${long}`])).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(decodedAll([`: ${'y'.repeat(STREAM_MAX_FRAME_CHARS - 10)}\n\n`, wire])).toEqual({ ok: true, value: everyEvent });
  });
});

describe('client rule constants', () => {
  it('fixes the response headers, the reconnect by end reason and the backoff', () => {
    expect(EVENT_STREAM_RESPONSE_HEADERS).toEqual({ 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
    expect(EVENT_STREAM_CLIENT).toEqual({
      readyTimeoutSeconds: 10,
      silenceHeartbeats: 3,
      fallbackPollSeconds: 15,
      retryAfterRefusalSeconds: 60,
      reconnectBaseMs: 1000,
      reconnectMaxMs: 30_000,
    });
    expect(EVENT_STREAM_RECONNECT_BY_END_REASON).toEqual({ idle: 'reopen_now', shutdown: 'reopen_after_delay', revoked: 'stop' });
    expect([0, 1, 2, 3, 4, 5, 6, 40, -1].map(reconnectDelayMs)).toEqual([1000, 2000, 4000, 8000, 16_000, 30_000, 30_000, 30_000, 1000]);
  });

  it('reads the refusal reason of a stream open from the error details', () => {
    expect(eventStreamRefusalReason(appError('not_found', 'off', { reason: 'events_disabled' }))).toBe('events_disabled');
    expect(eventStreamRefusalReason(appError('rate_limited', 'cap', { reason: 'event_stream_cap', scope: 'credential', limit: 4 }))).toBe('event_stream_cap');
    expect(eventStreamRefusalReason(appError('forbidden', 'kill', { reason: 'kill_switch' }))).toBe('kill_switch');
    expect(eventStreamRefusalReason(appError('not_found', 'Not found'))).toBeNull();
    expect(eventStreamRefusalReason(appError('rate_limited', 'bucket', { bucket: 'global_requests_per_minute' }))).toBeNull();
  });
});

describe('stream routes', () => {
  it('documents the agent and the owner stream with their own capability and caller', () => {
    expect(
      API_ROUTE_DOCS.filter((doc) => doc.route === 'agentEvents' || doc.route === 'ownerEvents').map((doc) => [
        API_ROUTES[doc.route].method,
        API_ROUTES[doc.route].path,
        doc.capability,
        apiRouteCallers(doc),
      ]),
    ).toEqual([
      ['GET', '/api/events', 'event:subscribe', ['agent']],
      ['GET', '/api/owner/events', 'event:watch', ['owner']],
    ]);
  });
});
