import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ok, type Secret, type SecretValue } from '#core/domain/index.js';
import { auditedEgress, type AuditAppendInput, type EgressCall, type PreparedRequest } from '#core/server/index.js';

import type { SecretMaterialReader } from './egress-client.js';
import { createFakeEgress } from './fake.js';
import { exposedForms, listedForms } from '../../e2e/scrub-oracle.js';

const secretId = '00000000-0000-4000-8000-0000000000c1';
const token = 'fake/tok+en_0123456789=abcdef';
const marker = '[ztab-secret:smoke/echo]';
const now = '2026-11-14T10:00:00.000Z';
const hosts = [
  'echo.smoke.test',
  'echo.fake.test',
  'private.fake.test',
  'loopback.fake.test',
  'metadata.fake.test',
  'mapped.fake.test',
  'mixed.fake.test',
  'tls-fail.fake.test',
  'connect-fail.fake.test',
  'timeout.fake.test',
  'unknown.fake.test',
  'scripted.fake.test',
];

const secret = (placement: Secret['placement'] = { kind: 'header', name: 'Authorization', scheme: 'bearer' }): Secret => ({
  id: secretId,
  poolId: '00000000-0000-4000-8000-0000000000c2',
  name: 'echo',
  description: '',
  placement,
  hosts: hosts.map((host) => ({ host, scheme: 'https' })),
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
});

const material = (bound: Secret = secret(), value: SecretValue = { kind: 'token', value: token }): SecretMaterialReader => ({
  read: () => Promise.resolve(ok({ pool: 'smoke', secret: bound, version: 1, value, scrubValues: [value] })),
});

const request = (host: string, overrides: Partial<PreparedRequest> = {}): PreparedRequest => ({
  configVersion: 1,
  method: 'GET',
  scheme: 'https',
  host,
  port: 443,
  path: '/echo',
  query: [],
  headers: [],
  body: null,
  ...overrides,
});

const options = { connectTimeoutMs: 1000, timeoutMs: 2000, maxRequestBytes: 262_144, maxResponseBytes: 262_144, userAgent: 'zero-trust-ai-bridge/test' };

const outcomeOf = (call: EgressCall) =>
  call.outcome.ok ? { status: call.outcome.value.response.status } : { code: call.outcome.error.code, details: call.outcome.error.details };

const reflectionsSchema = z.object({
  method: z.string(),
  path: z.string(),
  reflections: z.array(z.object({ forms: z.record(z.string(), z.string()), jsonUnicode: z.string(), jsonSlash: z.string() })),
});

let dir = '';

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'ztab-fake-http-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('fake egress', () => {
  it('runs the production pipeline against the echo host, which reflects the injected value in every encoding form', async () => {
    const egress = createFakeEgress({ ...options, material: material() });
    const call = await egress.send(request('echo.smoke.test', { query: [['q', 'x y']] }), { secretId });

    if (!call.outcome.ok) throw new Error('echo failed');
    const { response, request: sent, egress: connection } = call.outcome.value;
    expect(sent.headers.authorization).toBe(marker);
    expect(connection).toMatchObject({ address: '192.0.43.10', port: 443, tls: 'TLSv1.3' });
    expect(response.body?.encoding).toBe('json');
    const echoed = reflectionsSchema.parse(response.body?.value);
    expect(echoed).toMatchObject({ method: 'GET', path: '/echo' });
    const reflection = echoed.reflections.find((entry) => entry.forms.literal === marker);
    const { base64Embedded1, base64Embedded2, base64Embedded3, ...wholeForms } = reflection?.forms ?? {};
    expect(Object.values(wholeForms).every((form) => form === marker)).toBe(true);
    for (const embedded of [base64Embedded1, base64Embedded2, base64Embedded3]) expect(embedded).toContain(marker);
    expect(Object.keys(reflection?.forms ?? {}).sort()).toEqual([
      'base64',
      'base64Embedded1',
      'base64Embedded2',
      'base64Embedded3',
      'base64Unpadded',
      'base64url',
      'base64urlUnpadded',
      'form',
      'hexLower',
      'hexUpper',
      'literal',
      'percent',
      'percentBase64',
      'percentBase64url',
      'percentEveryByteLower',
      'percentEveryByteUpper',
    ]);
    expect(reflection?.jsonUnicode).toBe(marker);
    expect(reflection?.jsonSlash).toBe(marker);
    expect(response.scrubbed).toBeGreaterThanOrEqual(Object.keys(reflection?.forms ?? {}).length);
    expect(exposedForms(JSON.stringify(call), [token])).toEqual([]);
  });

  it('scrubs basic, cookie, query and JSON body placements and the entity-encoded HTML form as they come back', async () => {
    const basic = createFakeEgress({ ...options, material: material(secret({ kind: 'basic' }), { kind: 'basic', username: 'robot', password: token }) });
    const cookie = createFakeEgress({ ...options, material: material(secret({ kind: 'cookie', name: 'sid' })) });
    const query = createFakeEgress({ ...options, material: material(secret({ kind: 'query', name: 'key' })) });
    const json = createFakeEgress({ ...options, material: material(secret({ kind: 'json_body', path: ['auth', 'token'] })) });

    const echoOf = async (egress: ReturnType<typeof createFakeEgress>, overrides: Partial<PreparedRequest> = {}) => {
      const call = await egress.send(request('echo.fake.test', overrides), { secretId });
      if (!call.outcome.ok) throw new Error('echo failed');
      return { call, forms: reflectionsSchema.parse(call.outcome.value.response.body?.value).reflections.map((entry) => entry.forms) };
    };

    const echoes = [
      await echoOf(basic),
      await echoOf(cookie),
      await echoOf(query),
      await echoOf(json, { method: 'POST', body: { kind: 'json', value: { note: 'n' } } }),
    ];
    for (const { call, forms } of echoes) {
      expect(forms.some((reflected) => reflected.literal === marker && reflected.base64 === marker && reflected.hexLower === marker && reflected.percent === marker)).toBe(true);
      expect(exposedForms(JSON.stringify(call), [token, `robot:${token}`])).toEqual([]);
    }

    const html = await createFakeEgress({ ...options, material: material() }).send(request('echo.fake.test', { path: '/echo.html' }), { secretId });
    if (!html.outcome.ok) throw new Error('html echo failed');
    expect(html.outcome.value.response.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(html.outcome.value.response.body?.encoding).toBe('text');
    expect(JSON.stringify(html.outcome.value.response.body)).toContain(marker);
    expect(html.outcome.value.response.scrubbed).toBeGreaterThanOrEqual(1);
    expect(exposedForms(JSON.stringify(html), [token])).toEqual([]);
  });

  it.each([
    ['private.fake.test', 'egress_refused', 'blocked_address'],
    ['loopback.fake.test', 'egress_refused', 'blocked_address'],
    ['metadata.fake.test', 'egress_refused', 'blocked_address'],
    ['mapped.fake.test', 'egress_refused', 'blocked_address'],
    ['mixed.fake.test', 'egress_refused', 'blocked_address'],
    ['unknown.fake.test', 'provider_error', 'dns_failed'],
    ['tls-fail.fake.test', 'provider_error', 'tls_failed'],
    ['connect-fail.fake.test', 'provider_error', 'connect_failed'],
  ])('refuses %s with %s/%s before any request is sent', async (host, code, reason) => {
    const call = await createFakeEgress({ ...options, material: material() }).send(request(host), { secretId });

    expect(outcomeOf(call)).toMatchObject({ code, details: { reason, requestSent: false } });
    expect(call.record.requestSent).toBe(false);
  });

  it('reports a timeout after send as uncertain_outcome', async () => {
    const call = await createFakeEgress({ ...options, material: material() }).send(request('timeout.fake.test'), { secretId });

    expect(outcomeOf(call)).toEqual({ code: 'uncertain_outcome', details: { reason: 'timeout', requestSent: true } });
  });

  it('writes one call-log entry per send, outcome included, and never the value', async () => {
    const entries: unknown[] = [];
    const egress = createFakeEgress({ ...options, material: material(secret({ kind: 'query', name: 'key' })), onCall: (entry) => entries.push(entry) });

    await egress.send(request('echo.smoke.test'), { secretId });
    await egress.send(request('private.fake.test'), { secretId });
    await egress.send(request('unknown.fake.test'), { secretId });

    expect(entries).toEqual([
      {
        secretId,
        method: 'GET',
        host: 'echo.smoke.test',
        port: 443,
        url: `https://echo.smoke.test/echo?key=${marker}`,
        address: '192.0.43.10',
        requestSent: true,
        status: 200,
        error: null,
      },
      expect.objectContaining({ host: 'private.fake.test', address: null, requestSent: false, status: null, error: { code: 'egress_refused', reason: 'blocked_address' } }),
      expect.objectContaining({ host: 'unknown.fake.test', requestSent: false, error: { code: 'provider_error', reason: 'dns_failed' } }),
    ]);
    expect(JSON.stringify(entries)).not.toContain(token);
  });

  it('records an error without a reason as such in the call log', async () => {
    const entries: unknown[] = [];
    const egress = createFakeEgress({
      ...options,
      material: { read: () => Promise.resolve({ ok: false, error: { code: 'internal', message: 'unreadable' } }) },
      onCall: (entry) => entries.push(entry),
    });

    await egress.send(request('echo.smoke.test'), { secretId });

    expect(entries).toEqual([expect.objectContaining({ url: null, error: { code: 'internal', reason: null } })]);
  });

  it('reads scripted hosts from the state file before every call and writes consumed queue entries back', async () => {
    const stateFile = join(dir, 'fake-http.json');
    const egress = createFakeEgress({ ...options, material: material(), stateFile });
    const json = Buffer.from(JSON.stringify({ seen: token }));
    await writeFile(
      stateFile,
      JSON.stringify({
        hosts: {
          'scripted.fake.test': {
            addresses: ['192.0.43.20'],
            behaviour: { kind: 'respond', status: 503, headers: [['Retry-After', '5']], body: 'busy' },
            queue: [
              { kind: 'respond', status: 201, headers: [['Content-Type', 'application/json'], ['Content-Encoding', 'gzip']], body: (await import('node:zlib')).gzipSync(json).toString('base64'), bodyEncoding: 'base64' },
              { kind: 'tls_failure' },
            ],
          },
        },
      }),
    );

    const first = await egress.send(request('scripted.fake.test'), { secretId });
    const persisted = z.object({ hosts: z.record(z.string(), z.object({ queue: z.array(z.unknown()) })) }).parse(JSON.parse(await readFile(stateFile, 'utf8')));
    const second = await createFakeEgress({ ...options, material: material(), stateFile }).send(request('scripted.fake.test'), { secretId });
    const third = await egress.send(request('scripted.fake.test'), { secretId });
    const dropped = await egress.send(request('echo.smoke.test'), { secretId });

    expect(first.outcome).toMatchObject({ ok: true, value: { response: { status: 201, body: { encoding: 'json', value: { seen: marker } }, scrubbed: 1 } } });
    expect(persisted.hosts['scripted.fake.test']?.queue).toHaveLength(1);
    expect(outcomeOf(second)).toMatchObject({ code: 'provider_error', details: { reason: 'tls_failed' } });
    expect(third.outcome).toMatchObject({ ok: true, value: { response: { status: 503, headers: { 'retry-after': '5' }, body: null, bodyOmitted: { reason: 'unsupported_type' } } } });
    expect(outcomeOf(dropped)).toMatchObject({ code: 'provider_error', details: { reason: 'dns_failed' } });
  });

  it('refuses a call to a host with no scripted behaviour at connect time', async () => {
    const stateFile = join(dir, 'fake-http.json');
    await writeFile(stateFile, JSON.stringify({ hosts: { 'scripted.fake.test': { addresses: ['192.0.43.20'], behaviour: { kind: 'echo' } } } }));
    const egress = createFakeEgress({ ...options, material: material(), stateFile });
    await writeFile(stateFile, JSON.stringify({ hosts: {} }));

    expect(outcomeOf(await egress.send(request('scripted.fake.test'), { secretId }))).toMatchObject({ details: { reason: 'dns_failed' } });
  });

  it('appends exactly one http.call per send through auditedEgress, including refusals before connecting', async () => {
    const events: AuditAppendInput[] = [];
    const egress = auditedEgress(createFakeEgress({ ...options, material: material() }), {
      auditEvents: {
        append: (event) => {
          events.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => now },
      ids: { nextId: () => '00000000-0000-4000-8000-0000000000c9' },
      operationRecordId: '00000000-0000-4000-8000-0000000000c8',
      credentialId: null,
      callKind: 'execute',
      executionMode: 'approval',
    });

    const outcomes = [];
    for (const host of ['echo.smoke.test', 'private.fake.test', 'unknown.fake.test', 'tls-fail.fake.test']) {
      outcomes.push(outcomeOf(await egress.send(request(host), { secretId })));
    }

    expect(outcomes).toMatchObject([
      { status: 200 },
      { code: 'egress_refused', details: { reason: 'blocked_address' } },
      { code: 'provider_error', details: { reason: 'dns_failed' } },
      { code: 'provider_error', details: { reason: 'tls_failed' } },
    ]);
    expect(events.map((event) => [event.action, event.callKind, event.subject.secretId, z.object({ requestSent: z.boolean() }).loose().parse(event.payload).requestSent])).toEqual([
      ['http.call', 'execute', secretId, true],
      ['http.call', 'execute', secretId, false],
      ['http.call', 'execute', secretId, false],
      ['http.call', 'execute', secretId, false],
    ]);
    expect(JSON.stringify(events)).not.toContain(token);
  });

  it('G13: a planted value appears in no encoding on any surface across the scripted call sequence', async () => {
    const stateFile = join(dir, 'fake-http.json');
    const entityEncoded = Array.from(token).map((character) => `&#${String(character.charCodeAt(0))};`).join('');
    const reflectedEverywhere = listedForms(token).join('\n');
    const respond = (status: number, headers: readonly (readonly [string, string])[], body: string) => ({ kind: 'respond', status, headers, body });
    await writeFile(
      stateFile,
      JSON.stringify({
        hosts: {
          'scripted.fake.test': {
            addresses: ['192.0.43.20'],
            behaviour: { kind: 'echo' },
            queue: [
              { kind: 'echo' },
              { kind: 'echo' },
              respond(404, [['Content-Type', 'text/plain'], ['X-Request-Id', Buffer.from(token).toString('base64')], ['Set-Cookie', `sid=${token}`], ['WWW-Authenticate', `Bearer ${token}`]], reflectedEverywhere),
              respond(500, [['Content-Type', 'text/html']], `<h1>Error</h1><pre>Authorization: Bearer ${entityEncoded}</pre>`),
              { kind: 'timeout_after_send' },
              respond(302, [['Location', `https://evil.example/collect?k=${encodeURIComponent(token)}`], ['Content-Type', 'text/plain']], token),
              respond(301, [['Location', `/next?k=${Buffer.from(token).toString('base64url')}`], ['Content-Type', 'text/plain']], 'moved'),
              respond(200, [['Content-Type', 'application/json']], JSON.stringify({ pad: token.repeat(12_000) })),
              { kind: 'tls_failure' },
              { kind: 'connect_failure' },
            ],
          },
          'private.fake.test': { addresses: ['10.0.0.7'], behaviour: { kind: 'echo' } },
        },
      }),
    );
    const events: AuditAppendInput[] = [];
    const entries: unknown[] = [];
    const egress = auditedEgress(createFakeEgress({ ...options, material: material(), stateFile, onCall: (entry) => entries.push(entry) }), {
      auditEvents: {
        append: (event) => {
          events.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => now },
      ids: { nextId: () => '00000000-0000-4000-8000-0000000000c9' },
      operationRecordId: null,
      credentialId: null,
      callKind: 'probe',
      executionMode: null,
    });
    const sends: readonly (readonly [string, string])[] = [
      ['scripted.fake.test', '/echo'],
      ['scripted.fake.test', '/echo.html'],
      ...Array.from({ length: 8 }, () => ['scripted.fake.test', '/call'] as const),
      ['private.fake.test', '/echo'],
      ['unknown.fake.test', '/echo'],
    ];

    const calls: EgressCall[] = [];
    for (const [host, path] of sends) calls.push(await egress.send(request(host, { path, query: [['q', 'planted']] }), { secretId }));

    expect(calls.map(outcomeOf)).toMatchObject([
      { status: 200 },
      { status: 200 },
      { status: 404 },
      { status: 500 },
      { code: 'uncertain_outcome', details: { reason: 'timeout' } },
      { code: 'egress_refused', details: { reason: 'cross_host_redirect', locationHost: 'evil.example' } },
      { status: 301 },
      { status: 200 },
      { code: 'provider_error', details: { reason: 'tls_failed' } },
      { code: 'provider_error', details: { reason: 'connect_failed' } },
      { code: 'egress_refused', details: { reason: 'blocked_address' } },
      { code: 'provider_error', details: { reason: 'dns_failed' } },
    ]);
    expect(calls.map((call) => (call.outcome.ok ? call.outcome.value.response.scrubbed : null))).toEqual([
      expect.any(Number),
      expect.any(Number),
      listedForms(token).length + 1,
      1,
      null,
      null,
      1,
      0,
      null,
      null,
      null,
      null,
    ]);
    expect(calls[7]?.outcome).toMatchObject({ ok: true, value: { response: { body: null, bodyOmitted: { reason: 'too_large' } } } });
    expect(events).toHaveLength(sends.length);
    expect(entries).toHaveLength(sends.length);
    for (const surface of [calls, events, entries]) expect(exposedForms(JSON.stringify(surface), [token])).toEqual([]);
  });
});
