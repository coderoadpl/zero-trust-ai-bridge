import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';

import { z } from 'zod';

import type { EgressCall, EgressPort, PreparedRequest } from '#core/server/index.js';

import { publicAddressPolicy } from './address-policy.js';
import {
  createEgressClient,
  type EgressResolver,
  type EgressTransport,
  type SecretMaterialReader,
  type TransportOutcome,
  type TransportRequest,
} from './egress-client.js';

const behaviourSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('echo') }),
  z.strictObject({
    kind: z.literal('respond'),
    status: z.number().int().min(100).max(599),
    headers: z.tuple([z.string(), z.string()]).array().default([]),
    body: z.string().default(''),
    bodyEncoding: z.enum(['utf8', 'base64']).default('utf8'),
  }),
  z.strictObject({ kind: z.literal('connect_failure') }),
  z.strictObject({ kind: z.literal('tls_failure') }),
  z.strictObject({ kind: z.literal('timeout_after_send') }),
]);

const fakeHostSchema = z.strictObject({
  addresses: z.string().array(),
  behaviour: behaviourSchema,
  queue: behaviourSchema.array().default([]),
});

const fakeHttpStateSchema = z.strictObject({ hosts: z.record(z.string(), fakeHostSchema) });

type FakeHttpBehaviour = z.output<typeof behaviourSchema>;
type FakeHttpState = z.output<typeof fakeHttpStateSchema>;

interface FakeHttpCallLogEntry {
  secretId: string;
  method: PreparedRequest['method'];
  host: string;
  port: number;
  url: string | null;
  address: string | null;
  requestSent: boolean;
  status: number | null;
  error: { code: string; reason: string | null } | null;
}

interface FakeEgressOptions {
  material: SecretMaterialReader;
  stateFile?: string | undefined;
  onCall?: ((entry: FakeHttpCallLogEntry) => void) | undefined;
  connectTimeoutMs: number;
  timeoutMs: number;
  maxRequestBytes: number;
  maxResponseBytes: number;
  userAgent: string;
}

const echo: FakeHttpBehaviour = { kind: 'echo' };

const seededFakeHttpState = (): FakeHttpState => ({
  hosts: {
    'echo.smoke.test': { addresses: ['192.0.43.10'], behaviour: echo, queue: [] },
    'echo.fake.test': { addresses: ['192.0.43.11', '2620:0:2d0:200::10'], behaviour: echo, queue: [] },
    'private.fake.test': { addresses: ['10.0.0.7'], behaviour: echo, queue: [] },
    'loopback.fake.test': { addresses: ['127.0.0.1'], behaviour: echo, queue: [] },
    'metadata.fake.test': { addresses: ['169.254.169.254'], behaviour: echo, queue: [] },
    'mapped.fake.test': { addresses: ['::ffff:10.0.0.7'], behaviour: echo, queue: [] },
    'mixed.fake.test': { addresses: ['192.0.43.12', '192.168.1.10'], behaviour: echo, queue: [] },
    'tls-fail.fake.test': { addresses: ['192.0.43.13'], behaviour: { kind: 'tls_failure' }, queue: [] },
    'connect-fail.fake.test': { addresses: ['192.0.43.14'], behaviour: { kind: 'connect_failure' }, queue: [] },
    'timeout.fake.test': { addresses: ['192.0.43.15'], behaviour: { kind: 'timeout_after_send' }, queue: [] },
  },
});

const percentEveryByte = (bytes: Buffer, upper: boolean): string =>
  [...bytes].map((byte) => `%${byte.toString(16).padStart(2, '0')}`).map((escape) => (upper ? escape.toUpperCase() : escape)).join('');

const unpadded = (base64: string): string => base64.replace(/=+$/u, '');

const encodedForms = (value: string): Record<string, string> => {
  const bytes = Buffer.from(value, 'utf8');
  const base64 = bytes.toString('base64');
  const base64url = bytes.toString('base64url');
  return {
    literal: value,
    base64,
    base64Unpadded: unpadded(base64),
    base64url: `${base64url}${'='.repeat((4 - (base64url.length % 4)) % 4)}`,
    base64urlUnpadded: base64url,
    base64Embedded1: Buffer.concat([Buffer.from('x'), bytes, Buffer.from('-tail')]).toString('base64'),
    base64Embedded2: Buffer.concat([Buffer.from('xy'), bytes, Buffer.from('-tail')]).toString('base64'),
    base64Embedded3: Buffer.concat([Buffer.from('xyz'), bytes, Buffer.from('-tail')]).toString('base64'),
    hexLower: bytes.toString('hex'),
    hexUpper: bytes.toString('hex').toUpperCase(),
    percent: encodeURIComponent(value),
    percentEveryByteUpper: percentEveryByte(bytes, true),
    percentEveryByteLower: percentEveryByte(bytes, false),
    form: encodeURIComponent(value).replaceAll('%20', '+'),
    percentBase64: encodeURIComponent(base64),
    percentBase64url: encodeURIComponent(base64url),
  };
};

const codeUnits = (value: string): readonly number[] => Array.from({ length: value.length }, (_, index) => value.charCodeAt(index));

const unicodeEscaped = (value: string): string => codeUnits(value).map((code) => `\\u${code.toString(16).padStart(4, '0')}`).join('');

const slashEscaped = (value: string): string => JSON.stringify(value).slice(1, -1).replaceAll('/', '\\/');

const NAMED_ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };

const entityEncoded = (value: string): string =>
  codeUnits(value)
    .map((code, index) => NAMED_ENTITIES[String.fromCharCode(code)] ?? (index % 2 === 0 ? `&#${String(code)};` : `&#x${code.toString(16)};`))
    .join('');

const basicCredentials = (headerValue: string): readonly string[] => {
  const match = /^Basic\s+(\S+)$/iu.exec(headerValue);
  if (match?.[1] === undefined) return [];
  const decoded = Buffer.from(match[1], 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  return separator < 0 ? [decoded] : [decoded, decoded.slice(separator + 1)];
};

const jsonLeaves = (value: unknown): readonly string[] => {
  if (typeof value === 'string') return [value];
  if (typeof value !== 'object' || value === null) return [];
  return Object.values(value).flatMap(jsonLeaves);
};

const parsedJsonBody = (body: string): unknown => {
  try {
    return JSON.parse(body);
  } catch {
    return null;
  }
};

const reflectedValues = (request: TransportRequest, body: string): readonly string[] => {
  const query = new URLSearchParams(request.target.split('?')[1] ?? '');
  const candidates = [
    ...request.headers.flatMap(([name, value]) => [
      value,
      ...value.split(/\s+/u),
      ...(name === 'cookie' ? value.split(';').map((pair) => pair.slice(pair.indexOf('=') + 1).trim()) : []),
      ...(name === 'authorization' ? basicCredentials(value) : []),
    ]),
    ...[...query.values()],
    body,
    ...jsonLeaves(parsedJsonBody(body)),
  ];
  return [...new Set(candidates.filter((candidate) => candidate.length > 0))];
};

const respond = (status: number, headers: readonly (readonly [string, string])[], body: Buffer): TransportOutcome => ({
  ok: true,
  response: {
    status,
    headers: headers.map(([name, value]) => [name.toLowerCase(), value] as const),
    body: (async function* chunks() {
      yield await Promise.resolve(body);
    })(),
    tls: 'TLSv1.3',
    close: () => undefined,
  },
});

const echoResponse = (request: TransportRequest): TransportOutcome => {
  const body = request.body === null ? '' : Buffer.from(request.body).toString('utf8');
  const values = reflectedValues(request, body);
  const path = request.target.split('?')[0] ?? '';
  if (path.endsWith('.html')) {
    const html = `<!doctype html><pre>${values.map(entityEncoded).join('\n')}</pre>`;
    return respond(200, [['content-type', 'text/html; charset=utf-8']], Buffer.from(html, 'utf8'));
  }
  const reflections = values.map((value) => {
    const forms = JSON.stringify({ forms: encodedForms(value) });
    return `${forms.slice(0, -1)},"jsonUnicode":"${unicodeEscaped(value)}","jsonSlash":"${slashEscaped(value)}"}`;
  });
  const json = `{"method":${JSON.stringify(request.method)},"path":${JSON.stringify(path)},"reflections":[${reflections.join(',')}]}`;
  return respond(200, [['content-type', 'application/json']], Buffer.from(json, 'utf8'));
};

const outcomeFor = (behaviour: FakeHttpBehaviour, request: TransportRequest): TransportOutcome => {
  if (behaviour.kind === 'echo') return echoResponse(request);
  if (behaviour.kind === 'respond') return respond(behaviour.status, behaviour.headers, Buffer.from(behaviour.body, behaviour.bodyEncoding));
  if (behaviour.kind === 'connect_failure') return { ok: false, failure: { stage: 'connect', timedOut: false } };
  if (behaviour.kind === 'tls_failure') return { ok: false, failure: { stage: 'tls', timedOut: false } };
  return { ok: false, failure: { stage: 'sent', timedOut: true } };
};

const errorReason = (details: unknown): string | null => {
  const parsed = z.object({ reason: z.string() }).safeParse(details);
  return parsed.success ? parsed.data.reason : null;
};

const callLogEntry = (prepared: PreparedRequest, call: EgressCall): FakeHttpCallLogEntry => ({
  secretId: call.record.secretId,
  method: prepared.method,
  host: prepared.host,
  port: prepared.port,
  url: call.record.request?.url ?? null,
  address: call.record.egress?.address ?? null,
  requestSent: call.record.requestSent,
  status: call.record.response?.status ?? null,
  error: call.outcome.ok ? null : { code: call.outcome.error.code, reason: errorReason(call.outcome.error.details) },
});

export const createFakeEgress = (options: FakeEgressOptions): EgressPort => {
  let state = seededFakeHttpState();
  const loadState = async (): Promise<FakeHttpState> => {
    if (options.stateFile !== undefined && existsSync(options.stateFile)) {
      state = fakeHttpStateSchema.parse(JSON.parse(await readFile(options.stateFile, 'utf8')));
    }
    return state;
  };
  const saveState = async (): Promise<void> => {
    if (options.stateFile === undefined) return;
    await writeFile(options.stateFile, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  };
  const resolver: EgressResolver = {
    resolve: async (host) =>
      ((await loadState()).hosts[host]?.addresses ?? []).map((address) => ({ address, family: address.includes(':') ? 6 : 4 })),
  };
  const transport: EgressTransport = {
    exchange: async (request) => {
      const scripted = (await loadState()).hosts[request.host];
      if (scripted === undefined) return { ok: false, failure: { stage: 'connect', timedOut: false } };
      const [queued, ...rest] = scripted.queue;
      if (queued === undefined) return outcomeFor(scripted.behaviour, request);
      state = { hosts: { ...state.hosts, [request.host]: { ...scripted, queue: rest } } };
      await saveState();
      return outcomeFor(queued, request);
    },
  };
  const client = createEgressClient({
    resolver,
    addressPolicy: publicAddressPolicy,
    transport,
    material: options.material,
    connectTimeoutMs: options.connectTimeoutMs,
    timeoutMs: options.timeoutMs,
    maxRequestBytes: options.maxRequestBytes,
    maxResponseBytes: options.maxResponseBytes,
    userAgent: options.userAgent,
  });
  return {
    send: async (prepared, target) => {
      const call = await client.send(prepared, target);
      options.onCall?.(callLogEntry(prepared, call));
      return call;
    },
  };
};
