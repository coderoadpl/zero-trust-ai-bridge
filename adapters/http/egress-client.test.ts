import { spawn } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createNetServer, type AddressInfo, type Server as NetServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { appError, err, ok, validation, type Secret, type SecretValue } from '#core/domain/index.js';
import type { EgressCall, PreparedRequest } from '#core/server/index.js';

import { publicAddressPolicy, type AddressPolicy } from './address-policy.js';
import {
  createEgressClient,
  createSystemResolver,
  socketTransport,
  type EgressClientOptions,
  type EgressResolver,
  type EgressTransport,
  type SecretMaterialReader,
  type TransportOutcome,
  type TransportRequest,
} from './egress-client.js';
import { prepareRequest } from './operations/prepare-request.js';
import { withJsonField } from './placement.js';
import { randomSource, type Random } from '../../e2e/random-source.js';
import { exposedForms, listedForms } from '../../e2e/scrub-oracle.js';
import { selfSignedCertificate } from '../../e2e/self-signed-certificate.js';

vi.mock(import('./placement.js'), async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, withJsonField: vi.fn(actual.withJsonField) };
});

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const egressClientPath = fileURLToPath(new URL('./egress-client.ts', import.meta.url));

const secretId = '00000000-0000-4000-8000-0000000000a1';
const token = 'tok_live_9f8e7d6c5b4a3210';
const marker = '[ztab-secret:apis/todoist]';
const now = '2026-11-14T10:00:00.000Z';

const secret = (overrides: Partial<Secret> = {}): Secret => ({
  id: secretId,
  poolId: '00000000-0000-4000-8000-0000000000b1',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.example.com', scheme: 'https' }],
  extraRequestHeaders: ['X-Api-Version'],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 2,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
});

const tokenValue: SecretValue = { kind: 'token', value: token };

const materialFor = (bound: Secret, value: SecretValue = tokenValue, scrubValues: readonly SecretValue[] = [value]): SecretMaterialReader => ({
  read: (id) =>
    Promise.resolve(
      id === bound.id
        ? ok({ pool: 'apis', secret: bound, version: bound.currentVersion, value, scrubValues })
        : err(appError('not_found', 'Secret not found', { reason: 'secret_not_found' })),
    ),
});

const prepared = (overrides: Partial<PreparedRequest> = {}): PreparedRequest => ({
  configVersion: 1,
  method: 'GET',
  scheme: 'https',
  host: 'api.example.com',
  port: 443,
  path: '/api/v1/tasks',
  query: [],
  headers: [],
  body: null,
  ...overrides,
});

const staticResolver = (answers: Readonly<Record<string, readonly string[]>>): EgressResolver & { asked: string[] } => {
  const asked: string[] = [];
  return {
    asked,
    resolve: (host) => {
      asked.push(host);
      return Promise.resolve((answers[host] ?? []).map((address) => ({ address, family: address.includes(':') ? (6 as const) : (4 as const) })));
    },
  };
};

const chunked = (chunks: readonly Buffer[]): AsyncIterable<Uint8Array> => ({
  [Symbol.asyncIterator]: async function* iterate() {
    for (const chunk of chunks) yield await Promise.resolve(chunk);
  },
});

const failingBody = (): AsyncIterable<Uint8Array> => ({
  [Symbol.asyncIterator]: () => ({ next: () => Promise.reject(new Error(`reset while echoing ${token}`)) }),
});

const respond = (status: number, headers: readonly (readonly [string, string])[], body: string | Buffer = ''): TransportOutcome => ({
  ok: true,
  response: { status, headers, body: chunked([Buffer.from(body)]), tls: 'TLSv1.3', close: () => undefined },
});

const recording = (outcome: (request: TransportRequest) => TransportOutcome = () => respond(200, [])) => {
  const requests: TransportRequest[] = [];
  const transport: EgressTransport = {
    exchange: (request) => {
      requests.push(request);
      return Promise.resolve(outcome(request));
    },
  };
  return { requests, transport };
};

const clientWith = (overrides: Partial<EgressClientOptions> = {}) =>
  createEgressClient({
    resolver: staticResolver({ 'api.example.com': ['192.0.43.10'] }),
    addressPolicy: publicAddressPolicy,
    transport: recording().transport,
    material: materialFor(secret()),
    connectTimeoutMs: 1000,
    timeoutMs: 2000,
    maxRequestBytes: 4096,
    maxResponseBytes: 1024,
    userAgent: 'zero-trust-ai-bridge/test',
    ...overrides,
  });

const send = (client: ReturnType<typeof createEgressClient>, request: PreparedRequest = prepared()) => client.send(request, { secretId });

const detailsSchema = z.object({ reason: z.string().optional(), requestSent: z.boolean().optional() }).loose();

const failure = (call: EgressCall) => {
  if (call.outcome.ok) throw new Error('expected a failure');
  return { code: call.outcome.error.code, ...detailsSchema.parse(call.outcome.error.details) };
};

const success = (call: EgressCall) => {
  if (!call.outcome.ok) throw new Error(`expected success, got ${call.outcome.error.code}`);
  return call.outcome.value;
};

const header = (request: TransportRequest | undefined, name: string): string | undefined => request?.headers.find(([key]) => key === name)?.[1];

describe('egress pipeline', () => {
  it('measures the connection duration on the injected monotonic source despite a wall-clock jump', async () => {
    const ticks = [7000, 7042];
    const elapsed = vi.fn(() => ticks.shift() ?? Number.NaN);
    const wall = vi.spyOn(Date, 'now').mockReturnValueOnce(10_000_000).mockReturnValue(0);
    try {
      expect(success(await send(clientWith({ elapsed }))).egress).toMatchObject({ durationMs: 42 });
      expect(elapsed).toHaveBeenCalledTimes(2);
      expect(wall).not.toHaveBeenCalled();
    } finally { wall.mockRestore(); }
  });

  it('keeps the wall-clock duration for a client without a monotonic source', async () => {
    const wall = vi.spyOn(Date, 'now').mockReturnValueOnce(5000).mockReturnValue(5017);
    try {
      expect(success(await send(clientWith())).egress).toMatchObject({ durationMs: 17 });
    } finally { wall.mockRestore(); }
  });

  it('builds the request from the rule, sets the bridge headers, applies the placement last and records only the marker', async () => {
    const { requests, transport } = recording(() => respond(200, [['content-type', 'application/json']], '{"items":[]}'));
    const call = await send(
      clientWith({ transport }),
      prepared({ headers: [['Accept', 'application/json'], ['X-Api-Version', '2']], query: [['filter', 'today & tomorrow']] }),
    );

    const [request] = requests;
    expect(request).toMatchObject({ scheme: 'https', host: 'api.example.com', address: { address: '192.0.43.10', family: 4 }, port: 443, method: 'GET', body: null });
    expect(request?.target).toBe('/api/v1/tasks?filter=today%20%26%20tomorrow');
    expect(request?.headers).toEqual([
      ['accept', 'application/json'],
      ['x-api-version', '2'],
      ['host', 'api.example.com'],
      ['accept-encoding', 'gzip, deflate, br'],
      ['connection', 'close'],
      ['user-agent', 'zero-trust-ai-bridge/test'],
      ['authorization', `Bearer ${token}`],
    ]);
    expect(success(call)).toMatchObject({
      secret: { id: secretId, version: 2, configVersion: 1, approvalPolicy: 'batch' },
      request: {
        method: 'GET',
        url: 'https://api.example.com/api/v1/tasks?filter=today%20%26%20tomorrow',
        headers: { accept: 'application/json', authorization: marker, 'user-agent': 'zero-trust-ai-bridge/test' },
      },
      response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { items: [] } }, bodyOmitted: null, scrubbed: 0 },
      egress: { address: '192.0.43.10', port: 443, tls: 'TLSv1.3' },
    });
    expect(call.record).toMatchObject({ secretId, requestSent: true, request: success(call).request, response: success(call).response });
    expect(JSON.stringify(call)).not.toContain(token);
  });

  it.each([
    ['token header', { kind: 'header', name: 'Authorization', scheme: 'token' }, ['authorization', `token ${token}`], '/api/v1/tasks'],
    ['raw header', { kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, ['x-api-key', token], '/api/v1/tasks'],
    ['prefixed header', { kind: 'header', name: 'Authorization', scheme: 'prefix', prefix: 'Key=' }, ['authorization', `Key=${token}`], '/api/v1/tasks'],
    ['cookie', { kind: 'cookie', name: 'session' }, ['cookie', `session=${token}`], '/api/v1/tasks'],
    ['query', { kind: 'query', name: 'api_key' }, null, `/api/v1/tasks?page=2&api_key=${token}`],
  ] as const)('applies the %s placement and redacts it', async (_name, placement, wireHeader, target) => {
    const { requests, transport } = recording();
    const call = await send(
      clientWith({ transport, material: materialFor(secret({ placement })) }),
      prepared({ query: placement.kind === 'query' ? [['page', '2']] : [] }),
    );

    expect(requests[0]?.target).toBe(target);
    if (wireHeader !== null) expect(requests[0]?.headers.at(-1)).toEqual(wireHeader);
    const record = success(call).request;
    expect(JSON.stringify(record)).not.toContain(token);
    expect(JSON.stringify(record)).toContain(marker);
    if (placement.kind === 'query') expect(record.url).toBe(`https://api.example.com/api/v1/tasks?page=2&api_key=${marker}`);
  });

  it('applies basic placement as an Authorization header and scrubs both username:password and the password', async () => {
    const value: SecretValue = { kind: 'basic', username: 'robot', password: 'p4ssw0rd-0123456789' };
    const { requests, transport } = recording(() => respond(200, [['content-type', 'text/plain']], 'robot:p4ssw0rd-0123456789 then p4ssw0rd-0123456789'));
    const call = await send(clientWith({ transport, material: materialFor(secret({ placement: { kind: 'basic' } }), value) }));

    expect(header(requests[0], 'authorization')).toBe(`Basic ${Buffer.from('robot:p4ssw0rd-0123456789').toString('base64')}`);
    expect(success(call).request.headers.authorization).toBe(marker);
    expect(success(call).response).toMatchObject({ body: { encoding: 'text', value: `${marker} then ${marker}` }, scrubbed: 2 });
  });

  it('sets the JSON body field of json_body placement, creating intermediate objects, without touching the record', async () => {
    const { requests, transport } = recording();
    const call = await send(
      clientWith({ transport, material: materialFor(secret({ placement: { kind: 'json_body', path: ['auth', 'credentials', 'token'] } })) }),
      prepared({ method: 'POST', body: { kind: 'json', value: { query: 'x', auth: { scope: 'read' } } } }),
    );

    expect(JSON.parse(Buffer.from(requests[0]?.body ?? new Uint8Array()).toString('utf8'))).toEqual({
      query: 'x',
      auth: { scope: 'read', credentials: { token } },
    });
    expect(header(requests[0], 'content-type')).toBe('application/json');
    expect(JSON.stringify(call)).not.toContain(token);
  });

  it('refuses a body that passes prepareRequest with the marker but exceeds the cap once the real value is placed', async () => {
    const longValue: SecretValue = { kind: 'token', value: `tok_${'9'.repeat(200)}` };
    const placement: Secret['placement'] = { kind: 'json_body', path: ['token'] };
    const input = { pool: 'apis', secret: 'todoist', method: 'POST', host: 'api.example.com', path: '/api/v1/tasks', body: { kind: 'json', value: { q: 'x' } } };
    const limit = Buffer.byteLength(JSON.stringify({ q: 'x', token: marker }));
    const planned = prepareRequest(input, { pool: 'apis', secret: secret({ placement }) }, { maxRequestBytes: limit });
    if (!planned.ok) throw new Error(`expected prepareRequest to accept the body at the limit, got ${planned.error.code}`);
    const { requests, transport } = recording();
    const material = materialFor(secret({ placement }), longValue);

    const refused = await send(clientWith({ transport, material, maxRequestBytes: limit }), planned.value.request);
    const sentAtLimit = await send(
      clientWith({ transport, material, maxRequestBytes: Buffer.byteLength(JSON.stringify({ q: 'x', token: longValue.value })) }),
      planned.value.request,
    );

    expect(failure(refused)).toMatchObject({ code: 'validation', reason: 'request_too_large', requestSent: false });
    expect(refused.record.requestSent).toBe(false);
    expect(JSON.stringify(refused)).not.toContain(longValue.value);
    expect(success(sentAtLimit).response.status).toBe(200);
    expect(requests).toHaveLength(1);
  });

  it('serialises text and form bodies, keeps an agent content type and user agent, and states the length', async () => {
    const { requests, transport } = recording();
    const client = clientWith({ transport });

    await send(client, prepared({ method: 'POST', body: { kind: 'form', fields: [['name', 'a b'], ['tag', 'x&y']] } }));
    await send(client, prepared({ method: 'PUT', body: { kind: 'text', value: 'zażółć', contentType: 'text/plain; charset=utf-8' } }));
    await send(
      client,
      prepared({ method: 'PATCH', headers: [['Content-Type', 'application/merge-patch+json'], ['User-Agent', 'agent/1']], body: { kind: 'json', value: { a: 1 } } }),
    );

    const [form, text, json] = requests;
    expect(Buffer.from(form?.body ?? new Uint8Array()).toString('utf8')).toBe('name=a+b&tag=x%26y');
    expect(header(form, 'content-type')).toBe('application/x-www-form-urlencoded');
    expect(header(text, 'content-type')).toBe('text/plain; charset=utf-8');
    expect(header(text, 'content-length')).toBe(String(Buffer.byteLength('zażółć')));
    expect(header(json, 'content-type')).toBe('application/merge-patch+json');
    expect(json?.headers.filter(([name]) => name === 'content-type' || name === 'user-agent')).toEqual([
      ['content-type', 'application/merge-patch+json'],
      ['user-agent', 'agent/1'],
    ]);
  });

  it('puts a non-default port into the Host header and the recorded URL', async () => {
    const { requests, transport } = recording();
    const call = await send(
      clientWith({ transport, material: materialFor(secret({ hosts: [{ host: 'api.example.com', port: 8443, scheme: 'https' }] })) }),
      prepared({ port: 8443 }),
    );

    expect(header(requests[0], 'host')).toBe('api.example.com:8443');
    expect(success(call).request.url).toBe('https://api.example.com:8443/api/v1/tasks');
  });

  const refusals: readonly (readonly [string, Partial<PreparedRequest>, Partial<Secret>, string, string])[] = [
    ['a GET with a body', { body: { kind: 'json', value: {} } }, {}, 'validation', 'body_not_allowed'],
    ['a header outside the allowlist', { headers: [['Range', 'bytes=0-4']] }, {}, 'validation', 'forbidden_header'],
    ['an Authorization header', { headers: [['Authorization', 'Bearer mine']] }, { placement: { kind: 'query', name: 'key' } }, 'validation', 'forbidden_header'],
    ['a header value with a line break', { headers: [['Accept', 'a\r\nX-Evil: 1']] }, {}, 'validation', 'forbidden_header'],
    ['a header value outside visible ASCII', { headers: [['Accept-Language', '\u20ac']] }, {}, 'validation', 'forbidden_header'],
    ['a control character in a header value', { headers: [['User-Agent', 'agent\u0001']] }, {}, 'validation', 'forbidden_header'],
    ['a DEL in a header value', { headers: [['User-Agent', 'agent\u007f']] }, {}, 'validation', 'forbidden_header'],
    ['a text content type with a line break', { method: 'POST', body: { kind: 'text', value: 'x', contentType: 'text/plain\r\nX-Evil: 1' } }, {}, 'validation', 'forbidden_header'],
    ['a text content type outside visible ASCII', { method: 'POST', body: { kind: 'text', value: 'x', contentType: 'text/plain; charset=\u20ac' } }, {}, 'validation', 'forbidden_header'],
    ['a malformed header name', { headers: [['Bad Header', 'x']] }, {}, 'validation', 'forbidden_header'],
    ['a repeated header', { headers: [['Accept', 'a'], ['accept', 'b']] }, {}, 'validation', 'duplicate_header'],
    ['a header colliding with the placement', { headers: [['x-api-key', 'mine']] }, { placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' } }, 'validation', 'placement_collision'],
    ['a query pair colliding with the placement', { query: [['api_key', 'mine']] }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'],
    ['a form field colliding with the query placement', { method: 'POST', body: { kind: 'form', fields: [['API_KEY', 'mine']] } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'],
    ...['api.key', 'api key', 'api[key', 'api_key[]', 'api_key[0]', ' api_key'].map(
      (field) =>
        [`the form field ${JSON.stringify(field)} that a host reads as the query placement`, { method: 'POST', body: { kind: 'form', fields: [[field, 'mine']] } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'] as const,
    ),
    ['the query pair "api.key" that a host reads as the query placement', { query: [['api.key', 'mine']] }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'],
    ...['apikey', 'api-key', 'apiKey'].map(
      (name) => [`the look-alike query pair ${JSON.stringify(name)} beside the query placement`, { query: [[name, 'mine']] }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'] as const,
    ),
    ['a JSON key colliding with the query placement',{ method: 'POST', body: { kind: 'json', value: { api_key: 'mine' } } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'],
    ['a form-encoded text body under a query placement', { method: 'POST', body: { kind: 'text', value: 'api_key=mine', contentType: 'application/x-www-form-urlencoded' } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'body_not_allowed'],
    ['a JSON text body under a query placement', { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType: 'Application/JSON; charset=utf-8' } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'body_not_allowed'],
    ['a multipart text body under a query placement', { method: 'POST', body: { kind: 'text', value: 'x', contentType: 'multipart/form-data; boundary=b' } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'body_not_allowed'],
    ...['text/json', 'text/x-json', 'application/jsonrequest', 'text/vnd.api+json', 'text/plain; x="/json"', 'text/plain; x=a+json', 'application/xml', 'text/x-www-form-urlencoded'].map(
      (contentType) =>
        [`a ${contentType} text body under a query placement`, { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType } }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'body_not_allowed'] as const,
    ),
    [
      'a text/plain body sent under an agent text/json content type with a query placement',
      { method: 'POST', headers: [['Content-Type', 'text/json']], body: { kind: 'text', value: '{"api_key":"mine"}', contentType: 'text/plain' } },
      { placement: { kind: 'query', name: 'api_key' } },
      'validation',
      'content_type_mismatch',
    ],
    [
      'a json body under an agent form content type beside a query placement',
      { method: 'POST', headers: [['Content-Type', 'application/x-www-form-urlencoded']], body: { kind: 'json', value: { 'a&api_key=mine&b': 1 } } },
      { placement: { kind: 'query', name: 'api_key' } },
      'validation',
      'content_type_mismatch',
    ],
    ['a form body under an agent JSON content type', { method: 'POST', headers: [['Content-Type', 'application/json']], body: { kind: 'form', fields: [['a', 'b']] } }, {}, 'validation', 'content_type_mismatch'],
    ['a text body under an agent content type of another spelling', { method: 'POST', headers: [['Content-Type', 'text/csv']], body: { kind: 'text', value: 'x', contentType: 'text/plain' } }, {}, 'validation', 'content_type_mismatch'],
    ['an agent content type without a body', { headers: [['Content-Type', 'text/plain']] }, {}, 'validation', 'forbidden_header'],
    ['json_body placement without a body', { method: 'POST' }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'body_not_allowed'],
    ['json_body placement with a text body', { method: 'POST', body: { kind: 'text', value: 'x', contentType: 'text/plain' } }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'body_not_allowed'],
    ['json_body placement with a form body', { method: 'POST', body: { kind: 'form', fields: [] } }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'body_not_allowed'],
    ['json_body placement over an existing field', { method: 'POST', body: { kind: 'json', value: { token: 'mine' } } }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'placement_collision'],
    ['json_body placement through a non-object', { method: 'POST', body: { kind: 'json', value: { auth: 'x' } } }, { placement: { kind: 'json_body', path: ['auth', 'token'] } }, 'validation', 'placement_collision'],
    ['json_body placement into an array body', { method: 'POST', body: { kind: 'json', value: [1] } }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'placement_collision'],
    ['a dot-dot path', { path: '/repos/me/a/../../other' }, {}, 'validation', 'path_invalid'],
    ['a percent-encoded dot-dot path', { path: '/repos/%2e%2e/other' }, {}, 'validation', 'path_invalid'],
    ['a relative path', { path: 'api/v1' }, {}, 'validation', 'path_invalid'],
    ['a path smuggling a query', { path: '/api?x=1' }, {}, 'validation', 'path_invalid'],
    ['a path smuggling a fragment', { path: '/api#x' }, {}, 'validation', 'path_invalid'],
    ['a path smuggling an authority', { path: '//evil.example/x' }, {}, 'validation', 'path_invalid'],
    ['a path with whitespace', { path: '/a b' }, {}, 'validation', 'path_invalid'],
    ['a dot-dot-semicolon path', { path: '/a/..;/b' }, {}, 'validation', 'path_invalid'],
    ['an encoded slash in the path', { path: '/a%2Fb' }, {}, 'validation', 'path_invalid'],
    ['a query pair colliding with the placement in another case', { query: [['API_KEY', 'mine']] }, { placement: { kind: 'query', name: 'api_key' } }, 'validation', 'placement_collision'],
    ['json_body placement over a key differing only in case', { method: 'POST', body: { kind: 'json', value: { Token: 'mine' } } }, { placement: { kind: 'json_body', path: ['token'] } }, 'validation', 'placement_collision'],
    ['basic placement holding a token value', {}, { placement: { kind: 'basic' } }, 'internal', 'value_not_encodable'],
    ['another host', { host: 'evil.example.com' }, {}, 'constraint_violation', 'host_not_allowed'],
    ['another port', { port: 8443 }, {}, 'constraint_violation', 'host_not_allowed'],
    ['another scheme', { scheme: 'http', port: 443 }, {}, 'constraint_violation', 'host_not_allowed'],
    ['a stale binding', { configVersion: 2 }, {}, 'stale_target', 'secret_config_changed'],
  ];

  it.each(refusals)('refuses %s before resolving or connecting', async (_name, request, binding, code, reason) => {
    const resolver = staticResolver({ 'api.example.com': ['192.0.43.10'] });
    const { requests, transport } = recording();
    const call = await send(clientWith({ resolver, transport, material: materialFor(secret(binding)) }), prepared(request));

    expect(failure(call)).toMatchObject({ code, reason, requestSent: false });
    expect(resolver.asked).toEqual([]);
    expect(requests).toEqual([]);
    expect(call.record.requestSent).toBe(false);
    expect(JSON.stringify(call)).not.toContain(token);
  });

  it.each([
    ['text/plain under a query placement', 'text/plain', { kind: 'query', name: 'api_key' }],
    ['Text/Plain; Charset=UTF-8 under a query placement', 'Text/Plain; Charset=UTF-8', { kind: 'query', name: 'api_key' }],
    ['text/json under a header placement', 'text/json', { kind: 'header', name: 'Authorization', scheme: 'bearer' }],
    ['application/xml under a header placement', 'application/xml', { kind: 'header', name: 'Authorization', scheme: 'bearer' }],
  ] as const)('sends a text body of %s', async (_name, contentType, placement) => {
    const { requests, transport } = recording();
    const call = await send(clientWith({ transport, material: materialFor(secret({ placement })) }), prepared({ method: 'POST', body: { kind: 'text', value: 'api_key=mine', contentType } }));

    expect(success(call).response.status).toBe(200);
    expect(header(requests[0], 'content-type')).toBe(contentType);
  });

  it('sends a form field and a query pair whose names no host reads as the query placement', async () => {
    const { requests, transport } = recording();
    const call = await send(
      clientWith({ transport, material: materialFor(secret({ placement: { kind: 'query', name: 'api_key' } })) }),
      prepared({ method: 'POST', query: [['api_key2', 'x']], body: { kind: 'form', fields: [['xapi_key', 'y']] } }),
    );

    expect(success(call).response.status).toBe(200);
    expect(requests[0]?.target).toBe(`/api/v1/tasks?api_key2=x&api_key=${token}`);
    expect(Buffer.from(requests[0]?.body ?? new Uint8Array()).toString('utf8')).toBe('xapi_key=y');
  });

  it('passes a refused secret lookup through with requestSent false and no secret facts', async () => {
    const call = await clientWith().send(prepared(), { secretId: '00000000-0000-4000-8000-0000000000ff' });
    const unreadable = await clientWith({ material: { read: () => Promise.resolve(err(appError('internal', 'Secret value could not be read'))) } }).send(prepared(), { secretId });

    expect(failure(call)).toMatchObject({ code: 'not_found', reason: 'secret_not_found', requestSent: false });
    expect(call.record).toEqual({ secretId: '00000000-0000-4000-8000-0000000000ff', secret: null, request: null, response: null, egress: null, requestSent: false });
    expect(failure(unreadable)).toEqual({ code: 'internal', requestSent: false });
  });

  it('fails with dns_failed when the name has no answer, the resolver throws or the deadline passes first', async () => {
    const throwing: EgressResolver = { resolve: () => Promise.reject(new Error('SERVFAIL')) };
    const hanging: EgressResolver = { resolve: () => new Promise(() => undefined) };

    for (const resolver of [staticResolver({}), throwing, hanging]) {
      const { requests, transport } = recording();
      const call = await send(clientWith({ resolver, transport, timeoutMs: 50 }));
      expect(failure(call)).toMatchObject({ code: 'provider_error', reason: 'dns_failed', requestSent: false });
      expect(requests).toEqual([]);
    }
  });

  it('does not resolve once the whole-call deadline passed while the secret was being read', async () => {
    const resolver = staticResolver({ 'api.example.com': ['192.0.43.10'] });
    const slowMaterial: SecretMaterialReader = {
      read: async (id) => {
        await new Promise((resolve) => setTimeout(resolve, 80));
        return materialFor(secret()).read(id);
      },
    };
    const call = await send(clientWith({ resolver, material: slowMaterial, timeoutMs: 20 }));

    expect(failure(call)).toMatchObject({ code: 'provider_error', reason: 'dns_failed', requestSent: false });
    expect(resolver.asked).toEqual([]);
  });

  it.each([
    ['one public and one private answer', ['192.0.43.10', '10.0.0.7']],
    ['a private answer first', ['192.168.1.10', '192.0.43.10']],
    ['an IPv4-mapped private answer', ['::ffff:127.0.0.1']],
    ['the metadata address', ['169.254.169.254']],
  ])('refuses %s with blocked_address and never connects', async (_name, answers) => {
    const { requests, transport } = recording();
    const call = await send(clientWith({ resolver: staticResolver({ 'api.example.com': answers }), transport }));

    expect(failure(call)).toMatchObject({ code: 'egress_refused', reason: 'blocked_address', requestSent: false });
    expect(requests).toEqual([]);
    expect(call.record).toMatchObject({ egress: null, requestSent: false, request: { url: 'https://api.example.com/api/v1/tasks' } });
  });

  it('asks the resolver once and connects to the validated address even when a later answer would rebind', async () => {
    const answers = [['192.0.43.10'], ['127.0.0.1']];
    let asked = 0;
    const rebinding: EgressResolver = {
      resolve: () => {
        const answer = answers[Math.min(asked, 1)] ?? [];
        asked += 1;
        return Promise.resolve(answer.map((address) => ({ address, family: 4 as const })));
      },
    };
    const { requests, transport } = recording();
    await send(clientWith({ resolver: rebinding, transport }));

    expect(asked).toBe(1);
    expect(requests.map((request) => request.address.address)).toEqual(['192.0.43.10']);
  });

  describe('generated answers, rebinding resolvers and redirects', () => {
    interface Answer {
      address: string;
      allowed: boolean;
    }

    type Generator = (random: Random) => Answer;

    const octet = (random: Random): number => random.int(0, 255);
    const hexByte = (random: Random): string => random.int(0, 255).toString(16).padStart(2, '0');
    const hexGroup = (random: Random): string => random.int(0, 0xffff).toString(16);

    const publicV4 = (random: Random): string => `${random.pick([1, 8, 9, 23, 45, 93, 104, 151, 185])}.${octet(random)}.${octet(random)}.${random.int(1, 254)}`;
    const privateV4: readonly ((random: Random) => string)[] = [
      (random) => `0.${octet(random)}.${octet(random)}.${octet(random)}`,
      (random) => `10.${octet(random)}.${octet(random)}.${octet(random)}`,
      (random) => `100.${random.int(64, 127)}.${octet(random)}.${octet(random)}`,
      (random) => `127.${octet(random)}.${octet(random)}.${octet(random)}`,
      (random) => `169.254.${octet(random)}.${octet(random)}`,
      (random) => `172.${random.int(16, 31)}.${octet(random)}.${octet(random)}`,
      (random) => `192.0.0.${octet(random)}`,
      (random) => `192.168.${octet(random)}.${octet(random)}`,
      (random) => `198.${random.int(18, 19)}.${octet(random)}.${octet(random)}`,
      (random) => `${random.int(224, 255)}.${octet(random)}.${octet(random)}.${octet(random)}`,
    ];
    const documentationV4: readonly ((random: Random) => string)[] = [
      (random) => `192.0.2.${octet(random)}`,
      (random) => `198.51.100.${octet(random)}`,
      (random) => `203.0.113.${octet(random)}`,
    ];

    const embeddable = (random: Random): { v4: string; allowed: boolean } =>
      random.chance(0.3) ? { v4: publicV4(random), allowed: true } : { v4: random.pick([...privateV4, ...documentationV4])(random), allowed: false };
    const hexPair = (v4: string): string => {
      const [a = 0, b = 0, c = 0, d = 0] = v4.split('.').map(Number);
      return `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
    };
    const embedded =
      (wrap: (random: Random, v4: string) => string): Generator =>
      (random) => {
        const { v4, allowed } = embeddable(random);
        return { address: wrap(random, v4), allowed };
      };

    const publicAnswers: readonly Generator[] = [
      (random) => ({ address: publicV4(random), allowed: true }),
      (random) => ({ address: `${random.pick(['26', '2a'])}${hexByte(random)}:${hexGroup(random)}::${hexGroup(random)}`, allowed: true }),
    ];
    const anyAnswers: readonly Generator[] = [
      ...publicAnswers,
      (random) => ({ address: random.pick(privateV4)(random), allowed: false }),
      (random) => ({ address: random.pick(documentationV4)(random), allowed: false }),
      embedded((random, v4) => (random.chance(0.5) ? `::ffff:${v4}` : `::ffff:${hexPair(v4)}`)),
      embedded((_random, v4) => `::${v4}`),
      embedded((random, v4) => (random.chance(0.5) ? `64:ff9b::${v4}` : `64:ff9b::${hexPair(v4)}`)),
      embedded((random, v4) => `2002:${hexPair(v4)}::${hexGroup(random)}`),
      (random) => ({ address: `${random.pick(['fc00', `fd${hexByte(random)}`, 'fe80', 'ff02', '4000', '1000'])}:${hexGroup(random)}::${hexGroup(random)}`, allowed: false }),
      (random) => ({ address: `2001:db8:${hexGroup(random)}::${hexGroup(random)}`, allowed: false }),
      (random) => ({ address: `3fff:${random.int(0, 0xfff).toString(16)}::${hexGroup(random)}`, allowed: false }),
      (random) => ({ address: `2001:${random.int(0, 0x1ff).toString(16)}::${hexGroup(random)}`, allowed: false }),
    ];

    const answerList = (random: Random): readonly Answer[] => {
      const generators = random.chance(0.45) ? publicAnswers : anyAnswers;
      return Array.from({ length: random.int(1, 4) }, () => random.pick(generators)(random));
    };

    const resolved = (answers: readonly Answer[]) => answers.map(({ address }) => ({ address, family: address.includes(':') ? (6 as const) : (4 as const) }));

    const scriptedResolver = (steps: readonly (readonly Answer[])[]): EgressResolver & { asked: () => number } => {
      let asked = 0;
      return {
        asked: () => asked,
        resolve: () => {
          const step = steps[Math.min(asked, steps.length - 1)] ?? [];
          asked += 1;
          return Promise.resolve(resolved(step));
        },
      };
    };

    const SAME_ORIGIN_LOCATIONS = ['/api/v1/next', 'https://api.example.com/other?x=1', '?page=2', 'next'];
    const CROSS_ORIGIN_LOCATIONS = [
      'https://other.example.net/x',
      'https://api.example.com:8443/x',
      'http://api.example.com/x',
      '//evil.example/x',
      'https://169.254.169.254/latest/meta-data/',
      'https://[::ffff:10.0.0.7]/',
      `https://${token}.evil.example/`,
    ];

    type Reply = { kind: 'body' | 'same_origin' | 'cross_origin'; status: number; headers: readonly (readonly [string, string])[]; body: string };

    const reply = (random: Random): Reply => {
      const form = random.pick(listedForms(token));
      const kind = random.pick(['body', 'same_origin', 'cross_origin'] as const);
      if (kind === 'body') {
        return { kind, status: 200, headers: [['content-type', 'application/json']], body: `{"overflow":1e400,"n":${random.int(0, 9999)},"echo":"${form}"}` };
      }
      const status = random.pick([301, 302, 303, 307, 308]);
      const location = kind === 'same_origin' ? random.pick([...SAME_ORIGIN_LOCATIONS, `/api/v1/tasks?echo=${form}`]) : random.pick(CROSS_ORIGIN_LOCATIONS);
      return { kind, status, headers: [['location', location], ['content-type', 'text/plain']], body: `moved ${form}` };
    };

    it('connects only when every answer is allowed, always to the first answer, asks once and never follows a 3xx', async () => {
      const random = randomSource(0x5eed0101);
      for (let run = 0; run < 400; run += 1) {
        const answers = answerList(random);
        const resolver = scriptedResolver(random.chance(0.5) ? [answers, [{ address: '127.0.0.1', allowed: false }]] : [answers]);
        const scripted = reply(random);
        const { requests, transport } = recording(() => respond(scripted.status, scripted.headers, scripted.body));

        const call = await send(clientWith({ resolver, transport }));

        const context = JSON.stringify({ run, answers, scripted });
        const allowed = answers.every((answer) => answer.allowed);
        expect(resolver.asked(), context).toBe(1);
        expect(requests, context).toHaveLength(allowed ? 1 : 0);
        expect(exposedForms(JSON.stringify(call), [token]), context).toEqual([]);
        if (!allowed) {
          expect(failure(call), context).toMatchObject({ code: 'egress_refused', reason: 'blocked_address', requestSent: false });
          expect(call.record.egress, context).toBeNull();
          continue;
        }
        expect(requests[0]?.address, context).toEqual(resolved(answers)[0]);
        expect(call.record.egress?.address, context).toBe(answers[0]?.address);
        if (scripted.kind === 'cross_origin') {
          expect(failure(call), context).toMatchObject({ code: 'egress_refused', reason: 'cross_host_redirect', requestSent: true });
        } else {
          expect(success(call).response.status, context).toBe(scripted.status);
        }
      }
    });
  });

  it.each([
    [{ stage: 'connect', timedOut: false }, 'provider_error', 'connect_failed', false],
    [{ stage: 'connect', timedOut: true }, 'provider_error', 'connect_failed', false],
    [{ stage: 'tls', timedOut: false }, 'provider_error', 'tls_failed', false],
    [{ stage: 'request', timedOut: false }, 'provider_error', 'request_rejected', false],
    [{ stage: 'sent', timedOut: true }, 'uncertain_outcome', 'timeout', true],
    [{ stage: 'sent', timedOut: false }, 'uncertain_outcome', 'connection_lost', true],
  ] as const)('maps the transport failure %j to %s/%s', async (transportFailure, code, reason, requestSent) => {
    const { transport } = recording(() => ({ ok: false, failure: transportFailure }));
    const call = await send(clientWith({ transport }));

    expect(failure(call)).toMatchObject({ code, reason, requestSent });
    expect(call.record).toMatchObject({ requestSent, egress: { address: '192.0.43.10', port: 443, tls: null } });
  });

  it('keeps only allowlisted response headers, drops set-cookie, merges repeats and scrubs reflected values', async () => {
    const { transport } = recording(() =>
      respond(
        200,
        [
          ['content-type', 'application/json'],
          ['set-cookie', `session=${token}`],
          ['x-request-id', `req-${token}`],
          ['x-ratelimit-remaining', '9'],
          ['ratelimit-policy', '10;w=60'],
          ['link', '<https://api.example.com/p2>; rel="next"'],
          ['link', '<https://api.example.com/p9>; rel="last"'],
          ['location', 'https://api.example.com/elsewhere'],
          ['server', 'nginx'],
          ['www-authenticate', `Bearer realm="${token}"`],
        ],
        JSON.stringify({ echoed: token, nested: { list: [token] } }),
      ),
    );
    const response = success(await send(clientWith({ transport }))).response;

    expect(response.headers).toEqual({
      'content-type': 'application/json',
      'x-request-id': `req-${marker}`,
      'x-ratelimit-remaining': '9',
      'ratelimit-policy': '10;w=60',
      link: '<https://api.example.com/p2>; rel="next", <https://api.example.com/p9>; rel="last"',
    });
    expect(response.body).toEqual({ encoding: 'json', value: { echoed: marker, nested: { list: [marker] } } });
    expect(response.scrubbed).toBe(3);
  });

  it('scrubs decoded JSON strings and keys, so an escaped reflection never comes back as the literal value', async () => {
    const escaped = Array.from({ length: token.length }, (_, index) => `\\u${token.charCodeAt(index).toString(16).padStart(4, '0')}`).join('');
    const { transport } = recording(() => respond(200, [['content-type', 'application/json']], `{"echo":"${escaped}","${escaped}":[1,true,null,"${escaped}"]}`));
    const response = success(await send(clientWith({ transport }))).response;

    expect(response.body).toEqual({ encoding: 'json', value: { echo: marker, [marker]: [1, true, null, marker] } });
    expect(response.scrubbed).toBe(3);
    expect(JSON.stringify(response)).not.toContain(token);
  });

  const digits = '12345678901234567890';
  const ampersandValue = 'tok&live_9f8e7d6c5b4a3210';
  const percentBehindJsonEscape = (value: string): string => [...Buffer.from(value)].map((byte) => `\\u0025${byte.toString(16)}`).join('');
  const twoLayerViews = (text: string): readonly string[] => {
    const unescaped = text.replace(/\\u([0-9a-fA-F]{4})/gu, (_, unit: string) => String.fromCharCode(Number.parseInt(unit, 16)));
    return [unescaped.replace(/%([0-9a-fA-F]{2})/gu, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))), unescaped.replaceAll('&amp;', '&')];
  };

  it.each([
    ['a digits-only value reflected as a JSON number', digits, `{"n":${digits},"u":"${percentBehindJsonEscape(digits)}"}`],
    ['a number that overflows a double next to a percent form', token, `{"n":1e400,"u":"${percentBehindJsonEscape(token)}"}`],
    ['a number that overflows a double next to an escaped entity form', ampersandValue, `{"n":1e400,"u":"${ampersandValue.replace('&', '\\u0026amp;')}"}`],
  ])('scrubs the decoded strings of a JSON body that cannot come back as JSON: %s', async (_name, value, document) => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json']], document));
    const call = await send(clientWith({ transport, material: materialFor(secret(), { kind: 'token', value }) }));
    const { response } = success(call);
    if (response.body?.encoding !== 'text') throw new Error('expected a text body');

    expect(response.scrubbed).toBeGreaterThanOrEqual(1);
    expect(call.record.response).toEqual(response);
    expect(exposedForms(JSON.stringify(call), [value])).toEqual([]);
    for (const view of twoLayerViews(response.body.value)) expect(view).not.toContain(value);
  });

  it.each(['text/plain', 'text/json; charset=utf-8'])('scrubs a value behind a JSON escape plus a percent encoding in a %s body, outcome and record alike', async (contentType) => {
    const { transport } = recording(() => respond(200, [['content-type', contentType]], `{"u":"${percentBehindJsonEscape(token)}"}`));
    const call = await send(clientWith({ transport }));
    const { response } = success(call);
    if (response.body?.encoding !== 'text') throw new Error('expected a text body');

    expect(response.scrubbed).toBeGreaterThanOrEqual(1);
    expect(call.record.response).toEqual(response);
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
    for (const view of twoLayerViews(response.body.value)) expect(view).not.toContain(token);
  });

  it('scrubs a JSON-escaped value written into an HTML attribute, outcome and record alike', async () => {
    const quoted = 'tok"live_9f8e7d6c5b4a3210';
    const attribute = JSON.stringify({ t: quoted }).replaceAll('&', '&amp;').replaceAll('"', '&quot;');
    const { transport } = recording(() => respond(200, [['content-type', 'text/html']], `<div data-config="${attribute}"></div>`));
    const call = await send(clientWith({ transport, material: materialFor(secret(), { kind: 'token', value: quoted }) }));
    const { response } = success(call);

    expect(response.body).toEqual({ encoding: 'text', value: `<div data-config="{&quot;t&quot;:&quot;${marker}&quot;}"></div>` });
    expect(call.record.response).toEqual(response);
    expect(exposedForms(JSON.stringify(call), [quoted])).toEqual([]);
  });

  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(token, 'utf16le')]);
  const utf32 = Buffer.from([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x41]);

  it.each([
    ['json that does not parse', [['content-type', 'application/json']], '{"a":', { body: { encoding: 'text', value: '{"a":' }, bodyOmitted: null }],
    ['a +json type', [['content-type', 'application/problem+json; charset="UTF-8"']], '{"a":1}', { body: { encoding: 'json', value: { a: 1 } }, bodyOmitted: null }],
    ['html', [['content-type', 'text/html']], `<p>${token}</p>`, { body: { encoding: 'text', value: `<p>${marker}</p>` }, bodyOmitted: null, scrubbed: 1 }],
    ['xml', [['content-type', 'application/atom+xml']], '<feed/>', { body: { encoding: 'text', value: '<feed/>' } }],
    ['a form body', [['content-type', 'application/x-www-form-urlencoded']], 'a=1', { body: { encoding: 'text', value: 'a=1' } }],
    ['us-ascii text', [['content-type', 'text/plain; charset=US-ASCII']], 'plain', { body: { encoding: 'text', value: 'plain' } }],
    ['a binary type', [['content-type', 'image/png']], 'PNG...', { body: null, bodyOmitted: { reason: 'unsupported_type', bytesRead: 6 } }],
    ['no content type', [], 'mystery', { body: null, bodyOmitted: { reason: 'unsupported_type', bytesRead: 7 } }],
    ['a latin-1 charset', [['content-type', 'text/plain; charset=iso-8859-1']], 'café', { body: null, bodyOmitted: { reason: 'unsupported_encoding' } }],
    ['a UTF-16 byte-order mark', [['content-type', 'text/plain']], utf16, { body: null, bodyOmitted: { reason: 'unsupported_encoding', bytesRead: utf16.byteLength } }],
    ['a UTF-32 byte-order mark', [['content-type', 'text/plain']], utf32, { body: null, bodyOmitted: { reason: 'unsupported_encoding', bytesRead: utf32.byteLength } }],
    ['an empty body', [['content-type', 'application/json']], '', { body: null, bodyOmitted: null }],
  ] as const)('delivers %s according to the content-type rules', async (_name, headers, body, expected) => {
    const { transport } = recording(() => respond(200, headers, body));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject(expected);
  });

  const json = Buffer.from(JSON.stringify({ token }));

  it.each([
    ['gzip', gzipSync(json)],
    ['deflate', deflateSync(json)],
    ['br', brotliCompressSync(json)],
    [' GZIP ', gzipSync(json)],
    ['identity', json],
  ])('decodes the %s content encoding before scrubbing', async (encoding, body) => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json'], ['content-encoding', encoding]], body));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ body: { encoding: 'json', value: { token: marker } }, scrubbed: 1 });
  });

  it.each([
    ['an encoding the bridge does not decode', 'zstd', Buffer.from('zstd-frame'), 'unsupported_encoding', 10],
    ['a stacked encoding', 'gzip, br', gzipSync(json), 'unsupported_encoding', gzipSync(json).byteLength],
    ['a corrupt gzip stream', 'gzip', Buffer.from('not gzip at all'), 'unsupported_encoding', 15],
    ['a decompression bomb', 'gzip', gzipSync(Buffer.alloc(64 * 1024, 0x61)), 'too_large', gzipSync(Buffer.alloc(64 * 1024, 0x61)).byteLength],
    ['an inherited object member name', 'constructor', Buffer.from('payload'), 'unsupported_encoding', 7],
    ['the prototype accessor name', '__proto__', Buffer.from('payload'), 'unsupported_encoding', 7],
    ['a doubled identity in one line', 'identity, identity', Buffer.from('payload'), 'unsupported_encoding', 7],
  ])('omits the body for %s', async (_name, encoding, body, reason, bytesRead) => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json'], ['content-encoding', encoding]], body));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ status: 200, body: null, bodyOmitted: { reason, bytesRead } });
  });

  it.each([
    ['identity then gzip', ['identity', 'gzip'], gzipSync(json)],
    ['gzip then gzip', ['gzip', 'gzip'], gzipSync(gzipSync(json))],
    ['gzip then identity', ['gzip', 'identity'], gzipSync(json)],
  ])('omits the body for a stacked encoding sent as separate lines: %s', async (_name, codings, body) => {
    const headers = [['content-type', 'application/json'] as const, ...codings.map((coding) => ['content-encoding', coding] as const)];
    const { transport } = recording(() => respond(200, headers, body));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ body: null, bodyOmitted: { reason: 'unsupported_encoding', bytesRead: body.byteLength } });
  });

  it.each(['gzip', 'deflate', 'br'])('returns no body and no omission for an empty body sent with content-encoding %s', async (encoding) => {
    const { transport } = recording(() => respond(204, [['content-type', 'application/json'], ['content-encoding', encoding]]));

    expect(success(await send(clientWith({ transport }))).response).toEqual({
      status: 204,
      headers: { 'content-type': 'application/json' },
      body: null,
      bodyOmitted: null,
      scrubbed: 0,
    });
  });

  it('returns no body for a gzip stream that inflates to nothing', async () => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json'], ['content-encoding', 'gzip']], gzipSync(Buffer.alloc(0))));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ body: null, bodyOmitted: null, scrubbed: 0 });
  });

  it('decodes a single coding when another content-encoding line is empty', async () => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json'], ['content-encoding', ''], ['content-encoding', 'gzip']], gzipSync(json)));

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ body: { encoding: 'json', value: { token: marker } }, scrubbed: 1 });
  });

  it('stops reading and closes the response once the raw body passes the cap', async () => {
    let closed = false;
    const transport: EgressTransport = {
      exchange: () =>
        Promise.resolve({
          ok: true,
          response: {
            status: 200,
            headers: [['content-type', 'text/plain']],
            body: chunked([Buffer.alloc(600, 0x61), Buffer.alloc(600, 0x62), Buffer.alloc(600, 0x63)]),
            tls: null,
            close: () => {
              closed = true;
            },
          },
        }),
    };

    expect(success(await send(clientWith({ transport }))).response).toMatchObject({ body: null, bodyOmitted: { reason: 'too_large', bytesRead: 1200 } });
    expect(closed).toBe(true);
  });

  it('fails with uncertain_outcome when the body breaks off after the request was sent, without echoing the error', async () => {
    const transport: EgressTransport = {
      exchange: () => Promise.resolve({ ok: true, response: { status: 200, headers: [], body: failingBody(), tls: null, close: () => undefined } }),
    };
    const call = await send(clientWith({ transport }));

    expect(failure(call)).toMatchObject({ code: 'uncertain_outcome', reason: 'connection_lost', requestSent: true });
    expect(JSON.stringify(call)).not.toContain(token);
  });

  it('returns a same-origin redirect with its scrubbed location and refuses one to any other origin', async () => {
    const redirect = (location: string) => recording(() => respond(302, [['location', location], ['content-type', 'text/plain'], ['set-cookie', 'a=b']], 'moved')).transport;

    const same = success(await send(clientWith({ transport: redirect(`/api/v1/next?key=${token}`) }))).response;
    const cross = await send(clientWith({ transport: redirect(`https://evil.example/collect?key=${token}`) }));
    const otherPort = await send(clientWith({ transport: redirect('https://api.example.com:8443/x') }));
    const scheme = await send(clientWith({ transport: redirect('http://api.example.com/x') }));
    const broken = await send(clientWith({ transport: redirect('https://[::1') }));

    expect(same).toMatchObject({ status: 302, headers: { location: `/api/v1/next?key=${marker}` }, body: { encoding: 'text', value: 'moved' }, scrubbed: 1 });
    expect(failure(cross)).toMatchObject({ code: 'egress_refused', reason: 'cross_host_redirect', requestSent: true, locationHost: 'evil.example' });
    expect(cross.record).toMatchObject({ requestSent: true, response: { status: 302, headers: { 'content-type': 'text/plain' }, body: null, bodyOmitted: null } });
    expect(cross.record.response?.headers).not.toHaveProperty('location');
    expect(failure(otherPort)).toMatchObject({ reason: 'cross_host_redirect', locationHost: 'api.example.com:8443' });
    expect(failure(scheme)).toMatchObject({ reason: 'cross_host_redirect', locationHost: 'api.example.com' });
    expect(failure(broken)).toMatchObject({ reason: 'cross_host_redirect', locationHost: null });
    expect(JSON.stringify([same, cross, otherPort, scheme, broken])).not.toContain(token);
  });

  it('treats a 3xx without a Location as an ordinary response', async () => {
    const { transport } = recording(() => respond(304, [['etag', '"v1"']]));

    expect(success(await send(clientWith({ transport }))).response).toEqual({ status: 304, headers: { etag: '"v1"' }, body: null, bodyOmitted: null, scrubbed: 0 });
  });

  it.each([
    ['content-type', 'text/plain'],
    ['content-length', '2'],
    ['content-language', 'en'],
    ['cache-control', 'no-store'],
    ['date', 'Sat, 14 Nov 2026 10:00:00 GMT'],
    ['etag', '"v1"'],
    ['last-modified', 'Sat, 14 Nov 2026 09:00:00 GMT'],
    ['link', '</p2>; rel="next"'],
    ['retry-after', '5'],
    ['x-request-id', 'req-1'],
    ['ratelimit', 'limit=10, remaining=9'],
    ['ratelimit-policy', '10;w=60'],
    ['x-ratelimit-reset', '60'],
    ['x-ratelimit-limit', '5000'],
    ['x-ratelimit-used', '1'],
    ['x-ratelimit-resource', 'core'],
    ['x-ratelimit-scope', 'user'],
    ['x-ratelimit-remaining-minute', '9'],
    ['x-ratelimit-reset-requests', '1s'],
  ])('keeps the allowlisted response header %s', async (name, value) => {
    const { transport } = recording(() => respond(200, [[name, value]]));

    expect(success(await send(clientWith({ transport }))).response.headers).toEqual({ [name]: value });
  });

  const alphanumericValue = 'abc123def456ghi789jkl0';
  const mixedCaseValue = 'AbCdEf0123456789GhIjKl';

  it.each([
    ['an ordinary rate-limit name with a mixed-case value as a suffix', mixedCaseValue, `X-RateLimit-Remaining-${mixedCaseValue}`, 1],
    ['an ordinary rate-limit name with a mixed-case value already case-folded by the transport', mixedCaseValue, `x-ratelimit-remaining-${mixedCaseValue.toLowerCase()}`, 1],
    ['a rate-limit header named after the value', token, `x-ratelimit-${token}`, 0],
    ['an ordinary rate-limit name with the value as a suffix', alphanumericValue, `x-ratelimit-remaining-${alphanumericValue}`, 1],
    ['an ordinary rate-limit name with the hex form of the value as a suffix', alphanumericValue, `x-ratelimit-limit-${Buffer.from(alphanumericValue).toString('hex')}`, 1],
    ['a rate-limit name outside the ordinary set', token, 'x-ratelimit-debug', 0],
    ['an ordinary rate-limit name past the length cap', token, `x-ratelimit-reset${'-ab'.repeat(20)}`, 0],
  ])('drops %s', async (_name, value, name, scrubbed) => {
    const { transport } = recording(() => respond(200, [[name, '9'], ['X-RateLimit-Remaining', '8']]));
    const call = await send(clientWith({ transport, material: materialFor(secret(), { kind: 'token', value }) }));
    const { response } = success(call);

    expect(response.headers).toEqual({ 'x-ratelimit-remaining': '8' });
    expect(response.scrubbed).toBe(scrubbed);
    expect(exposedForms(JSON.stringify(call), [value])).toEqual([]);
    expect(JSON.stringify(call).toLowerCase()).not.toContain(value.toLowerCase());
  });

  it.each(['set-cookie', 'set-cookie2', 'www-authenticate', 'proxy-authenticate', 'authorization', 'server', 'x-powered-by', 'content-encoding', 'location', 'access-control-allow-origin', 'x-debug-token'])(
    'drops the response header %s from a 200',
    async (name) => {
      const { transport } = recording(() => respond(200, [[name, `${name}-value`]]));

      expect(success(await send(clientWith({ transport }))).response.headers).toEqual({});
    },
  );

  it.each([
    ['a UTF-16 charset', 'text/plain; charset=UTF-16', 'unsupported_encoding'],
    ['a UTF-32 charset', 'application/json; charset=utf-32', 'unsupported_encoding'],
    ['a windows-1252 charset', 'text/html; charset=windows-1252', 'unsupported_encoding'],
    ['an unhyphenated utf8 charset', 'text/plain; charset=utf8', 'unsupported_encoding'],
    ['javascript', 'application/javascript', 'unsupported_type'],
    ['octet-stream', 'application/octet-stream', 'unsupported_type'],
    ['multipart', 'multipart/form-data; boundary=x', 'unsupported_type'],
    ['a json-like suffix that is not +json', 'application/jsonp', 'unsupported_type'],
  ])('omits a body with %s and delivers none of it', async (_name, contentType, reason) => {
    const { transport } = recording(() => respond(200, [['content-type', contentType]], token));
    const response = success(await send(clientWith({ transport }))).response;

    expect(response).toMatchObject({ body: null, bodyOmitted: { reason, bytesRead: token.length }, scrubbed: 0 });
    expect(JSON.stringify(response)).not.toContain(token);
  });

  it.each([
    ['a quoted UTF-8 charset', 'text/plain; charset="UTF-8"', Buffer.from(token)],
    ['a UTF-8 byte-order mark', 'text/plain', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(token)])],
    ['a UTF-16 big-endian byte-order mark without a charset', 'text/plain', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(token, 'utf16le').swap16()])],
  ])('decides %s by the charset rule', async (name, contentType, body) => {
    const { transport } = recording(() => respond(200, [['content-type', contentType]], body));
    const response = success(await send(clientWith({ transport }))).response;

    expect(response).toMatchObject(
      name.includes('UTF-16') ? { body: null, bodyOmitted: { reason: 'unsupported_encoding' } } : { body: { encoding: 'text', value: marker }, scrubbed: 1 },
    );
  });
});

describe('error path scrubbing', () => {
  const planted: Partial<Secret> = { placement: { kind: 'query', name: 'key' } };
  const leaking = (where: string) => new Error(`${where} https://api.example.com/api/v1/tasks?key=${token} (${Buffer.from(token).toString('base64')})`);
  const throwingTransport: EgressTransport = { exchange: () => Promise.reject(leaking('socket hang up')) };
  const resolverError: EgressResolver = { resolve: () => Promise.reject(leaking('getaddrinfo ENOTFOUND')) };
  const breakingBody = (): TransportOutcome => ({ ok: true, response: { status: 200, headers: [], body: failingBody(), tls: null, close: () => undefined } });
  const transportFailing = (stage: 'connect' | 'tls' | 'request' | 'sent', timedOut: boolean) => recording(() => ({ ok: false, failure: { stage, timedOut } })).transport;
  const scripted = (outcome: TransportOutcome) => recording(() => outcome).transport;

  const branches: readonly (readonly [string, Partial<EgressClientOptions>, Partial<Secret>, Partial<PreparedRequest>, string, string])[] = [
    ['a stale binding', {}, planted, { configVersion: 9 }, 'stale_target', 'secret_config_changed'],
    ['a host outside the rules', {}, planted, { host: 'evil.example.com' }, 'constraint_violation', 'host_not_allowed'],
    ['a header named like the value', {}, planted, { headers: [[token, 'x']] }, 'validation', 'forbidden_header'],
    ['a header that repeats as the value', {}, { ...planted, extraRequestHeaders: [token] }, { headers: [[token, '1'], [token.toUpperCase(), '2']] }, 'validation', 'duplicate_header'],
    ['a URL that does not parse', {}, { ...planted, hosts: [{ host: 'bad host.example', scheme: 'https' }] }, { host: 'bad host.example' }, 'validation', 'path_invalid'],
    ['a resolver error that echoes the URL', { resolver: resolverError }, planted, {}, 'provider_error', 'dns_failed'],
    ['a blocked answer', { resolver: staticResolver({ 'api.example.com': ['10.0.0.7'] }) }, planted, {}, 'egress_refused', 'blocked_address'],
    ['a connect failure', { transport: transportFailing('connect', false) }, planted, {}, 'provider_error', 'connect_failed'],
    ['a TLS failure', { transport: transportFailing('tls', false) }, planted, {}, 'provider_error', 'tls_failed'],
    ['a request the client refuses', { transport: transportFailing('request', false) }, planted, {}, 'provider_error', 'request_rejected'],
    ['a timeout after send', { transport: transportFailing('sent', true) }, planted, {}, 'uncertain_outcome', 'timeout'],
    ['a transport that throws an error echoing the URL', { transport: throwingTransport }, planted, {}, 'uncertain_outcome', 'connection_lost'],
    ['a body stream that breaks with an echoing error', { transport: scripted(breakingBody()) }, planted, {}, 'uncertain_outcome', 'connection_lost'],
    [
      'a cross-origin redirect to a host named after the value',
      { transport: scripted(respond(302, [['location', `https://${token}.evil.example/?k=${encodeURIComponent(token)}`], ['x-request-id', token]])) },
      planted,
      {},
      'egress_refused',
      'cross_host_redirect',
    ],
  ];

  it.each(branches)('scrubs %s before it leaves the adapter', async (_name, overrides, binding, request, code, reason) => {
    const call = await send(clientWith({ material: materialFor(secret(binding)), ...overrides }), prepared({ query: [['echo', token]], ...request }));

    expect(failure(call)).toMatchObject({ code, reason });
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });

  const mixedCase = 'Tok_Live_9F8E7D6C5B4A3210xyz';
  const percentEvery = [...Buffer.from(mixedCase)].map((byte) => `%${byte.toString(16).toUpperCase()}`).join('');

  it.each([
    ['literally', `https://${mixedCase}.evil.example/`],
    ['percent-encoded byte by byte', `https://${percentEvery}.evil.example/`],
    ['percent-encoded byte by byte in lowercase', `https://${percentEvery.toLowerCase()}.evil.example/`],
    ['literally after a subdomain', `https://cb.${mixedCase}.evil.example:8443/`],
  ])('drops a cross-origin redirect host that reflects a mixed-case value %s', async (_name, location) => {
    const material = materialFor(secret(), { kind: 'token', value: mixedCase });
    const call = await send(clientWith({ material, transport: scripted(respond(302, [['location', location]])) }));
    const serialised = JSON.stringify(call);

    expect(failure(call)).toMatchObject({ code: 'egress_refused', reason: 'cross_host_redirect', locationHost: null });
    expect(exposedForms(serialised, [mixedCase, mixedCase.toLowerCase()])).toEqual([]);
    expect(serialised.toLowerCase()).not.toContain(mixedCase.toLowerCase());
  });

  it('keeps the host of a cross-origin redirect that reflects the value only in its path or query', async () => {
    const call = await send(clientWith({ transport: scripted(respond(302, [['location', `https://Evil.Example/${token}?k=${encodeURIComponent(token)}`]])) }));

    expect(failure(call)).toMatchObject({ locationHost: 'evil.example' });
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });

  it('records a transport that throws as a sent attempt', async () => {
    const call = await send(clientWith({ transport: throwingTransport }));

    expect(failure(call)).toMatchObject({ code: 'uncertain_outcome', reason: 'connection_lost', requestSent: true });
    expect(call.record).toMatchObject({ requestSent: true, egress: { address: '192.0.43.10', tls: null } });
  });

  it('scrubs an error message that names the value', async () => {
    vi.mocked(withJsonField).mockImplementationOnce((_body, _path, placed) =>
      err(validation(`collision ${placed} (${Buffer.from(placed).toString('base64')})`)),
    );
    const call = await send(
      clientWith({ material: materialFor(secret({ placement: { kind: 'json_body', path: ['token'] } })) }),
      prepared({ method: 'POST', body: { kind: 'json', value: { q: 'x' } } }),
    );
    if (call.outcome.ok) throw new Error('expected a failure');

    expect(call.outcome.error.message).toBe(`collision ${marker} (${marker})`);
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });

  it('puts the marker where an error detail named the value', async () => {
    const header = await send(clientWith({ material: materialFor(secret(planted)) }), prepared({ headers: [[token, 'x']] }));
    const redirect = await send(clientWith({ transport: scripted(respond(302, [['location', `https://${token.toUpperCase()}.evil.example/`]])) }));

    expect(failure(header)).toMatchObject({ header: marker });
    expect(failure(redirect)).toMatchObject({ locationHost: `${marker}.evil.example` });
  });

  it('scrubs a JSON body that does not parse as text and a stored request that carried the value', async () => {
    const { transport } = recording(() => respond(200, [['content-type', 'application/json']], `{"error":"bad key ${encodeURIComponent(token)}"`));
    const call = await send(clientWith({ material: materialFor(secret(planted)), transport }), prepared({ query: [['echo', token]], headers: [['Accept', token]] }));

    expect(success(call).response).toMatchObject({ body: { encoding: 'text', value: `{"error":"bad key ${marker}"` }, scrubbed: 1 });
    expect(success(call).request).toMatchObject({ url: `https://api.example.com/api/v1/tasks?echo=${marker}&key=${marker}`, headers: { accept: marker } });
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });
});

describe('createSystemResolver', () => {
  it('asks for A and AAAA records once each and keeps whatever answered', async () => {
    const asked: string[] = [];
    const resolver = (v4: Promise<string[]>, v6: Promise<string[]>) =>
      createSystemResolver({
        timeoutMs: 100,
        dns: {
          resolve4: (host) => {
            asked.push(`A ${host}`);
            return v4;
          },
          resolve6: (host) => {
            asked.push(`AAAA ${host}`);
            return v6;
          },
        },
      });
    const nodata = () => Promise.reject(new Error('ENODATA'));

    await expect(resolver(Promise.resolve(['192.0.43.10']), Promise.resolve(['2620:0:2d0:200::10'])).resolve('api.example.com')).resolves.toEqual([
      { address: '192.0.43.10', family: 4 },
      { address: '2620:0:2d0:200::10', family: 6 },
    ]);
    await expect(resolver(nodata(), Promise.resolve(['2620:0:2d0:200::10'])).resolve('v6.example.com')).resolves.toEqual([{ address: '2620:0:2d0:200::10', family: 6 }]);
    await expect(resolver(Promise.resolve(['192.0.43.10']), nodata()).resolve('v4.example.com')).resolves.toEqual([{ address: '192.0.43.10', family: 4 }]);
    await expect(resolver(nodata(), nodata()).resolve('none.example.com')).resolves.toEqual([]);
    expect(asked.filter((entry) => entry.endsWith('api.example.com'))).toEqual(['A api.example.com', 'AAAA api.example.com']);
    expect(typeof createSystemResolver({ timeoutMs: 100 }).resolve).toBe('function');
  });
});

const stubHost = 'stub.egress.test';
const certificate = selfSignedCertificate(stubHost);
const loopbackOnly: AddressPolicy = { allows: (address) => address === '127.0.0.1' };

interface StubSeen {
  path: string;
  headers: IncomingMessage['headers'];
  localAddress: string | undefined;
}

const seen: StubSeen[] = [];

const stubHandler = (request: IncomingMessage, response: ServerResponse): void => {
  const path = request.url ?? '/';
  seen.push({ path, headers: request.headers, localAddress: request.socket.localAddress });
  request.resume();
  if (path === '/hang') return;
  if (path === '/slow-body') {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.write('partial');
    return;
  }
  if (path === '/gzip') {
    response.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
    response.end(gzipSync(JSON.stringify({ authorization: request.headers.authorization ?? null })));
    return;
  }
  if (path === '/br') {
    response.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'br' });
    response.end(brotliCompressSync(JSON.stringify({ authorization: request.headers.authorization ?? null })));
    return;
  }
  if (path === '/bomb') {
    response.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' });
    response.end(gzipSync(Buffer.alloc(64 * 1024, 0x61)));
    return;
  }
  if (path === '/zstd') {
    response.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'zstd' });
    response.end(Buffer.from('zstd-frame'));
    return;
  }
  if (path === '/big') {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.end(Buffer.alloc(8192, 0x61));
    return;
  }
  if (path.startsWith('/rate-limit-name/')) {
    response.writeHead(200, [`X-RateLimit-Remaining-${path.slice('/rate-limit-name/'.length)}`, '9', 'X-RateLimit-Remaining', '8', 'Content-Type', 'Text/Plain', 'X-Request-Id', 'req-1']);
    response.end('ok');
    return;
  }
  if (path === '/same') {
    response.writeHead(302, { location: '/next', 'content-type': 'text/plain' });
    response.end('moved');
    return;
  }
  if (path === '/cross') {
    response.writeHead(302, { location: 'https://evil.example/collect', 'content-type': 'text/plain' });
    response.end('moved');
    return;
  }
  response.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'sid=1', 'x-request-id': 'req-1' });
  response.end(JSON.stringify({ path, authorization: request.headers.authorization ?? null, host: request.headers.host ?? null }));
};

const listen = async (server: Server | NetServer): Promise<number> => {
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('stub has no port');
  return (address satisfies AddressInfo).port;
};

const closeServer = async (server: Server | NetServer): Promise<void> => {
  if ('closeAllConnections' in server) server.closeAllConnections();
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
};

describe('real socket transport against a local stub', () => {
  const tlsStub = createHttpsServer({ key: certificate.key, cert: certificate.cert }, stubHandler);
  const plainStub = createHttpServer(stubHandler);
  const sockets: Socket[] = [];
  const silent = createNetServer((socket) => {
    sockets.push(socket);
  });
  let tlsPort = 0;
  let plainPort = 0;
  let silentPort = 0;

  beforeAll(async () => {
    tlsPort = await listen(tlsStub);
    plainPort = await listen(plainStub);
    silentPort = await listen(silent);
  });

  afterAll(async () => {
    for (const socket of sockets) socket.destroy();
    await Promise.all([closeServer(tlsStub), closeServer(plainStub), closeServer(silent)]);
  });

  const stubClient = (overrides: Partial<EgressClientOptions> = {}, bound: Partial<Secret> = {}) =>
    createEgressClient({
      resolver: staticResolver({ [stubHost]: ['127.0.0.1'], 'other.egress.test': ['127.0.0.1'] }),
      addressPolicy: loopbackOnly,
      transport: socketTransport({ trustAnchors: [certificate.cert] }),
      material: materialFor(secret({ hosts: [{ host: stubHost, port: tlsPort, scheme: 'https' }], ...bound })),
      connectTimeoutMs: 1000,
      timeoutMs: 3000,
      maxRequestBytes: 4096,
      maxResponseBytes: 4096,
      userAgent: 'zero-trust-ai-bridge/test',
      ...overrides,
    });

  const stubRequest = (path: string, overrides: Partial<PreparedRequest> = {}): PreparedRequest =>
    prepared({ host: stubHost, port: tlsPort, path, ...overrides });

  it('verifies the certificate against the trust anchors, sends the placement and returns a scrubbed result', async () => {
    seen.length = 0;
    const call = await send(stubClient(), stubRequest('/ok'));
    const result = success(call);

    expect(result.egress).toMatchObject({ address: '127.0.0.1', port: tlsPort });
    expect(result.egress.tls).toMatch(/^TLSv1\.[23]$/u);
    expect(result.response).toMatchObject({
      status: 200,
      headers: { 'content-type': 'application/json', 'x-request-id': 'req-1' },
      body: { encoding: 'json', value: { path: '/ok', authorization: `Bearer ${marker}`, host: `${stubHost}:${String(tlsPort)}` } },
      scrubbed: 1,
    });
    expect(result.response.headers).not.toHaveProperty('set-cookie');
    expect(seen.at(-1)?.headers).toMatchObject({ authorization: `Bearer ${token}`, 'accept-encoding': 'gzip, deflate, br', 'user-agent': 'zero-trust-ai-bridge/test', connection: 'close' });
    expect(JSON.stringify(call)).not.toContain(token);
  });

  it('drops a kept response header whose name carries a mixed-case value in the case the host sent it', async () => {
    const value = 'AbCdEf0123456789GhIjKl';
    const call = await send(stubClient({ material: materialFor(secret({ hosts: [{ host: stubHost, port: tlsPort, scheme: 'https' }] }), { kind: 'token', value }) }), stubRequest(`/rate-limit-name/${value}`));
    const { response } = success(call);

    expect(response).toMatchObject({ headers: { 'x-ratelimit-remaining': '8', 'content-type': 'Text/Plain', 'x-request-id': 'req-1' }, body: { encoding: 'text', value: 'ok' }, scrubbed: 1 });
    expect(Object.keys(response.headers).filter((name) => name.startsWith('x-ratelimit-'))).toEqual(['x-ratelimit-remaining']);
    expect(JSON.stringify(call).toLowerCase()).not.toContain(value.toLowerCase());
  });

  it('decodes gzip and br bodies from the wire before scrubbing them', async () => {
    for (const path of ['/gzip', '/br']) {
      expect(success(await send(stubClient(), stubRequest(path))).response).toMatchObject({ body: { encoding: 'json', value: { authorization: `Bearer ${marker}` } }, scrubbed: 1 });
    }
  });

  it('returns a same-origin redirect and refuses a cross-origin one without following either', async () => {
    seen.length = 0;
    const same = success(await send(stubClient(), stubRequest('/same'))).response;
    const cross = await send(stubClient(), stubRequest('/cross'));

    expect(same).toMatchObject({ status: 302, headers: { location: '/next' } });
    expect(failure(cross)).toMatchObject({ code: 'egress_refused', reason: 'cross_host_redirect', requestSent: true, locationHost: 'evil.example' });
    expect(seen.map((entry) => entry.path)).toEqual(['/same', '/cross']);
  });

  it('omits a body larger than the cap', async () => {
    expect(success(await send(stubClient({ maxResponseBytes: 1024 }), stubRequest('/big'))).response).toMatchObject({ body: null, bodyOmitted: { reason: 'too_large' } });
  });

  it('caps the decompressed size of a small gzip body that inflates past the limit', async () => {
    const bomb = success(await send(stubClient(), stubRequest('/bomb'))).response;

    expect(bomb).toMatchObject({ status: 200, body: null, bodyOmitted: { reason: 'too_large' } });
    expect(bomb.bodyOmitted?.bytesRead).toBeLessThan(4096);
  });

  it('returns a body in a content encoding the bridge does not decode as unsupported_encoding', async () => {
    expect(success(await send(stubClient(), stubRequest('/zstd'))).response).toMatchObject({
      status: 200,
      body: null,
      bodyOmitted: { reason: 'unsupported_encoding', bytesRead: 10 },
    });
  });

  it('turns a header the HTTP client refuses into request_rejected before any byte is sent, over TLS and plain HTTP', async () => {
    seen.length = 0;
    const overTls = await send(stubClient({ userAgent: 'agent \u20ac' }), stubRequest('/ok'));
    const overPlain = await send(
      stubClient({ userAgent: 'agent \u0001' }, { hosts: [{ host: stubHost, port: plainPort, scheme: 'http' }] }),
      stubRequest('/ok', { scheme: 'http', port: plainPort }),
    );

    for (const call of [overTls, overPlain]) {
      expect(failure(call)).toMatchObject({ code: 'provider_error', reason: 'request_rejected', requestSent: false });
      expect(call.record.requestSent).toBe(false);
    }
    expect(seen).toEqual([]);
  });

  it('fails with uncertain_outcome when the whole-call timeout passes after the request was sent', async () => {
    const hung = await send(stubClient({ timeoutMs: 300 }), stubRequest('/hang'));
    const slow = await send(stubClient({ timeoutMs: 300 }), stubRequest('/slow-body'));

    expect(failure(hung)).toMatchObject({ code: 'uncertain_outcome', reason: 'timeout', requestSent: true });
    expect(failure(slow)).toMatchObject({ code: 'uncertain_outcome', reason: 'timeout', requestSent: true });
  });

  it('fails before sending when nothing listens or the TLS handshake never completes', async () => {
    const refused = await send(
      stubClient({}, { hosts: [{ host: stubHost, port: 1, scheme: 'https' }] }),
      stubRequest('/ok', { port: 1 }),
    );
    const silentHandshake = await send(
      stubClient({ connectTimeoutMs: 200 }, { hosts: [{ host: stubHost, port: silentPort, scheme: 'https' }] }),
      stubRequest('/ok', { port: silentPort }),
    );

    expect(failure(refused)).toMatchObject({ code: 'provider_error', reason: 'connect_failed', requestSent: false });
    expect(failure(silentHandshake)).toMatchObject({ code: 'provider_error', reason: 'tls_failed', requestSent: false });
  });

  it('refuses a certificate that does not name the host', async () => {
    const call = await send(
      stubClient({}, { hosts: [{ host: 'other.egress.test', port: tlsPort, scheme: 'https' }] }),
      stubRequest('/ok', { host: 'other.egress.test' }),
    );

    expect(failure(call)).toMatchObject({ code: 'provider_error', reason: 'tls_failed', requestSent: false });
  });

  it('keeps the value out of every real socket and TLS failure while the URL or a header carries it', async () => {
    const queryPlacement: Partial<Secret> = { placement: { kind: 'query', name: 'key' } };
    const at = (port: number, extra: Partial<Secret> = {}): Partial<Secret> => ({ ...queryPlacement, hosts: [{ host: stubHost, port, scheme: 'https' }], ...extra });
    const calls = [
      await send(stubClient({}, at(1)), stubRequest('/ok', { port: 1 })),
      await send(stubClient({ connectTimeoutMs: 200 }, at(silentPort)), stubRequest('/ok', { port: silentPort })),
      await send(
        stubClient({}, { ...queryPlacement, hosts: [{ host: 'other.egress.test', port: tlsPort, scheme: 'https' }] }),
        stubRequest('/ok', { host: 'other.egress.test' }),
      ),
      await send(stubClient({ transport: socketTransport() }, at(tlsPort)), stubRequest('/ok')),
      await send(stubClient({ userAgent: 'agent €' }, at(tlsPort)), stubRequest('/ok')),
      await send(stubClient({ timeoutMs: 300 }), stubRequest('/hang')),
    ];

    expect(calls.map((call) => failure(call).reason)).toEqual(['connect_failed', 'tls_failed', 'tls_failed', 'tls_failed', 'request_rejected', 'timeout']);
    for (const call of calls) expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });

  it('speaks plain HTTP only to a host rule the owner opted into', async () => {
    const call = await send(
      stubClient({}, { hosts: [{ host: stubHost, port: plainPort, scheme: 'http' }] }),
      stubRequest('/ok', { scheme: 'http', port: plainPort }),
    );

    expect(success(call)).toMatchObject({ egress: { tls: null }, response: { status: 200, body: { encoding: 'json', value: { authorization: `Bearer ${marker}` } } } });
  });

  it('refuses the self-signed stub with the bundled CA list even when NODE_TLS_REJECT_UNAUTHORIZED=0', async () => {
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    try {
      const call = await send(stubClient({ transport: socketTransport() }), stubRequest('/ok'));
      expect(failure(call)).toMatchObject({ code: 'provider_error', reason: 'tls_failed', requestSent: false });
    } finally {
      if (previous === undefined) Reflect.deleteProperty(process.env, 'NODE_TLS_REJECT_UNAUTHORIZED');
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
    }
  });

  it('refuses the stub in a process whose environment trusts its CA and disables verification', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-egress-tls-'));
    const caFile = join(dir, 'stub-ca.pem');
    await writeFile(caFile, certificate.cert, { mode: 0o600 });
    const script = `
      import { request } from 'node:https';
      const { createEgressClient, socketTransport } = await import(${JSON.stringify(egressClientPath)});
      const port = Number(process.env.STUB_PORT);
      const control = await new Promise((resolve) => {
        const outgoing = request({ host: '127.0.0.1', port, servername: ${JSON.stringify(stubHost)}, path: '/control' }, (response) => {
          response.resume();
          resolve(response.statusCode);
        });
        outgoing.on('error', () => resolve('error'));
        outgoing.end();
      });
      const secret = ${JSON.stringify(secret({ hosts: [{ host: stubHost, scheme: 'https' }] }))};
      secret.hosts = [{ host: ${JSON.stringify(stubHost)}, port, scheme: 'https' }];
      const client = createEgressClient({
        resolver: { resolve: async () => [{ address: '127.0.0.1', family: 4 }] },
        addressPolicy: { allows: (address) => address === '127.0.0.1' },
        transport: socketTransport(),
        material: { read: async () => ({ ok: true, value: { pool: 'apis', secret, version: 2, value: { kind: 'token', value: 'child-token-0123456789' }, scrubValues: [] } }) },
        connectTimeoutMs: 2000,
        timeoutMs: 4000,
        maxRequestBytes: 4096,
        maxResponseBytes: 4096,
        userAgent: 'child',
      });
      const call = await client.send({ configVersion: 1, method: 'GET', scheme: 'https', host: ${JSON.stringify(stubHost)}, port, path: '/ok', query: [], headers: [], body: null }, { secretId: secret.id });
      process.stdout.write(JSON.stringify({ control, outcome: call.outcome, requestSent: call.record.requestSent }));
    `;
    try {
      const output = await new Promise<string>((resolve, reject) => {
        const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script], {
          cwd: repoRoot,
          env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0', NODE_EXTRA_CA_CERTS: caFile, STUB_PORT: String(tlsPort) },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk: Buffer) => {
          stdout += chunk.toString('utf8');
        });
        child.stderr.on('data', (chunk: Buffer) => {
          stderr += chunk.toString('utf8');
        });
        child.on('error', reject);
        child.on('close', (code) => {
          if (code === 0) resolve(stdout);
          else reject(new Error(`child exited ${String(code)}: ${stderr}`));
        });
      });
      const parsed = z
        .object({ control: z.unknown(), requestSent: z.boolean(), outcome: z.object({ ok: z.literal(false), error: z.object({ code: z.string(), details: detailsSchema }) }) })
        .parse(JSON.parse(output));

      expect(parsed.control).toBe(200);
      expect(parsed.outcome.error).toMatchObject({ code: 'provider_error', details: { reason: 'tls_failed', requestSent: false } });
      expect(parsed.requestSent).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it('connects directly to the validated address whatever the proxy environment says', async () => {
    const proxied: Socket[] = [];
    const proxy = createNetServer((socket) => {
      proxied.push(socket);
      socket.destroy();
    });
    const proxyPort = await listen(proxy);
    const keys = ['HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy', 'ALL_PROXY', 'NODE_USE_ENV_PROXY', 'NO_PROXY'] as const;
    const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
    for (const key of keys) process.env[key] = key === 'NODE_USE_ENV_PROXY' ? '1' : key === 'NO_PROXY' ? '' : `http://127.0.0.1:${String(proxyPort)}`;
    try {
      seen.length = 0;
      const call = await send(stubClient(), stubRequest('/ok'));
      expect(success(call).response.status).toBe(200);
      expect(seen.map((entry) => entry.path)).toEqual(['/ok']);
      expect(proxied).toEqual([]);
    } finally {
      for (const key of keys) {
        const value = previous[key];
        if (value === undefined) Reflect.deleteProperty(process.env, key);
        else process.env[key] = value;
      }
      await closeServer(proxy);
    }
  });

  it('asks a rebinding resolver once and connects to the address it validated', async () => {
    let asked = 0;
    const targets: string[] = [];
    const real = socketTransport({ trustAnchors: [certificate.cert] });
    const rebinding: EgressResolver = {
      resolve: () => {
        asked += 1;
        return Promise.resolve([{ address: asked === 1 ? '127.0.0.1' : '127.0.0.2', family: 4 }]);
      },
    };
    seen.length = 0;
    const call = await send(
      stubClient({
        resolver: rebinding,
        transport: {
          exchange: (request) => {
            targets.push(request.address.address);
            return real.exchange(request);
          },
        },
      }),
      stubRequest('/ok'),
    );

    expect(success(call).egress.address).toBe('127.0.0.1');
    expect(asked).toBe(1);
    expect(targets).toEqual(['127.0.0.1']);
    expect(seen.map((entry) => entry.localAddress)).toEqual(['127.0.0.1']);
  });

  it('generates a certificate the stub can serve', () => {
    expect(new X509Certificate(certificate.cert).subjectAltName).toBe(`DNS:${stubHost}`);
  });
});
