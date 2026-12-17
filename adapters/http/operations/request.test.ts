import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { err, ok, rateLimited, type AppError, type JsonObject, type JsonValue, type Result, type Secret, type SecretValue } from '#core/domain/index.js';
import { createOperationRegistry, type EgressPort, type SecretMetadataPort, type SecretsProviderCtx, type SecretState } from '#core/server/index.js';

import type { SecretMaterialReader } from '../egress-client.js';
import { createFakeEgress } from '../fake.js';
import { createHttpOperationDescriptors } from './request.js';

const now = '2026-11-14T08:00:00.000Z';
const poolId = '00000000-0000-4000-8000-0000000000c1';
const secretId = '00000000-0000-4000-8000-0000000000c2';
const token = 'request-token-0123456789abcdef';
const marker = '[ztab-secret:apis/echo]';

const secretWith = (overrides: Partial<Secret> = {}): Secret => ({
  id: secretId,
  poolId,
  name: 'echo',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [
    { host: 'echo.fake.test', scheme: 'https' },
    { host: 'plain.fake.test', scheme: 'http' },
  ],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 4,
  currentVersion: 2,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
});

const stateWith = (secret: Secret, destroyed = false): SecretState => ({
  secret,
  versions: [{ secretId, version: secret.currentVersion, valueLength: token.length, createdAt: now, supersededAt: null, usableUntil: null, destroyedAt: destroyed ? now : null }],
});

const metadata = (state: SecretState | null): SecretMetadataPort => ({
  findPoolByName: (name) => Promise.resolve(name === 'apis' ? { id: poolId, name: 'apis', description: '', createdAt: now, updatedAt: now } : null),
  findByName: ({ name }) => Promise.resolve(name === 'echo' ? state : null),
  findById: () => Promise.resolve(state),
});

const material = (secret: Secret): SecretMaterialReader => {
  const value: SecretValue = { kind: 'token', value: token };
  return { read: () => Promise.resolve(ok({ pool: 'apis', secret, version: secret.currentVersion, value, scrubValues: [value] })) };
};

const fakeEgress = (secret: Secret): EgressPort =>
  createFakeEgress({ material: material(secret), connectTimeoutMs: 1000, timeoutMs: 2000, maxRequestBytes: 4096, maxResponseBytes: 262_144, userAgent: 'zero-trust-ai-bridge/test' });

interface CtxOptions {
  secret?: Secret;
  state?: SecretState | null;
  executionMode?: SecretsProviderCtx['executionMode'];
  secretBucket?: Result<void, AppError>;
  egress?: EgressPort;
}

const ctxWith = (options: CtxOptions = {}): SecretsProviderCtx & { buckets: string[] } => {
  const secret = options.secret ?? secretWith();
  const buckets: string[] = [];
  const quota = {
    consumeSecretCall: (bound: Pick<Secret, 'id'>) => {
      buckets.push(`secret:${bound.id}`);
      return Promise.resolve(options.secretBucket ?? ok(undefined));
    },
    consumeOutboundCall: () => {
      buckets.push('outbound');
      return Promise.resolve(ok(undefined));
    },
  };
  return {
    buckets,
    secrets: metadata(options.state === undefined ? stateWith(secret) : options.state),
    egress: options.egress ?? fakeEgress(secret),
    audit: { providerCall: () => Promise.resolve(ok(undefined)) },
    quota,
    executionMode: options.executionMode ?? 'approval',
  };
};

const [descriptor] = createHttpOperationDescriptors({ maxRequestBytes: 4096, maxPreviewChars: 32 });
if (descriptor === undefined) throw new Error('missing descriptor');
const { handlers } = descriptor;

const input = (overrides: Record<string, JsonValue> = {}): JsonObject => ({ pool: 'apis', secret: 'echo', method: 'GET', host: 'echo.fake.test', path: '/echo', ...overrides });

const anchor = { secretId, poolId, configVersion: 4, placementKind: 'header', hostRule: { host: 'echo.fake.test', port: 443, scheme: 'https' } };

const refusal = (result: Result<unknown, AppError>): { code: string } & Record<string, unknown> => {
  if (result.ok) throw new Error('expected a refusal');
  return { code: result.error.code, ...z.looseObject({}).parse(result.error.details ?? {}) };
};

const value = <Output>(result: Result<Output, AppError>): Output => {
  if (!result.ok) throw new Error(`expected success, got ${result.error.code}`);
  return result.value;
};

describe('http.request handlers', () => {
  it('names the secret and the host:port it calls, with an absent port named as the default', () => {
    expect(handlers.resourceSelector(input())).toEqual(['secret:apis/echo', 'host:echo.fake.test:default']);
    expect(handlers.resourceSelector(input({ port: 8443 }))).toEqual(['secret:apis/echo', 'host:echo.fake.test:8443']);
  });

  it('captures the binding anchor through the metadata port without an outbound call', async () => {
    const ctx = ctxWith();

    expect(value(await descriptor.handlers.captureState?.(ctx, input()) ?? err(rateLimited()))).toEqual(anchor);
    expect(ctx.buckets).toEqual([]);
  });

  it.each([
    ['an unknown pool', ctxWith(), input({ pool: 'other' }), { code: 'not_found', reason: 'secret_not_found' }],
    ['an unknown name', ctxWith(), input({ secret: 'missing' }), { code: 'not_found', reason: 'secret_not_found' }],
    ['a revoked secret', ctxWith({ secret: secretWith({ revokedAt: now }) }), input(), { code: 'forbidden', reason: 'secret_revoked' }],
    ['a destroyed current version', ctxWith({ state: stateWith(secretWith(), true) }), input(), { code: 'forbidden', reason: 'secret_no_usable_version' }],
    ['a missing current version row', ctxWith({ state: { secret: secretWith(), versions: [] } }), input(), { code: 'forbidden', reason: 'secret_no_usable_version' }],
    ['a host outside the rules', ctxWith(), input({ host: 'evil.fake.test' }), { code: 'constraint_violation', reason: 'host_not_allowed' }],
    ['a malformed input', ctxWith(), input({ method: 'TRACE' }), { code: 'validation', reason: 'input_invalid' }],
  ] as const)('refuses %s at capture, preview, auto routing and execution', async (_name, ctx, raw, expected) => {
    expect(refusal(await descriptor.handlers.captureState?.(ctx, raw) ?? ok(null))).toMatchObject(expected);
    expect(refusal(await handlers.preview(ctx, raw))).toMatchObject(expected);
    expect(refusal(await handlers.execute(ctx, raw, anchor))).toMatchObject({ ...expected, requestSent: false });
    if (expected.reason !== 'host_not_allowed' && expected.reason !== 'secret_no_usable_version') {
      expect(refusal(await descriptor.handlers.autoAllowed?.(ctx, raw) ?? ok(true))).toMatchObject(expected);
    }
    expect(ctx.buckets).toEqual([]);
  });

  it('allows auto routing only when the secret policy is auto', async () => {
    expect(value(await descriptor.handlers.autoAllowed?.(ctxWith(), input()) ?? ok(true))).toBe(false);
    expect(value(await descriptor.handlers.autoAllowed?.(ctxWith({ secret: secretWith({ approvalPolicy: 'auto' }) }), input()) ?? ok(false))).toBe(true);
  });

  it('renders trusted secret, host and method blocks and caps every agent-authored part in the untrusted lane', async () => {
    const preview = value(
      await handlers.preview(
        ctxWith(),
        input({ method: 'POST', query: [['q', 'x'.repeat(40)]], headers: { Accept: 'application/json' }, body: { kind: 'json', value: { note: 'y'.repeat(40) } } }),
      ),
    );

    expect(preview.block).toEqual({
      kind: 'group',
      blocks: [
        {
          kind: 'resource',
          role: 'Secret',
          provider: 'http',
          id: 'apis/echo',
          title: 'apis/echo',
          meta: { placement: 'header', currentVersion: '2', approvalPolicy: 'batch', configVersion: '4' },
        },
        { kind: 'resource', role: 'Host', provider: 'http', id: 'echo.fake.test:443', title: 'echo.fake.test:443', meta: { scheme: 'https' } },
        { kind: 'text', label: 'Method', value: 'POST' },
        { kind: 'count', label: 'request body bytes', value: Buffer.byteLength(JSON.stringify({ note: 'y'.repeat(40) })) },
      ],
    });
    expect(preview.untrusted.map((entry) => entry.label)).toEqual(['Path', 'Query', 'Headers', 'Body']);
    expect(preview.untrusted[0]?.value).toBe('/echo');
    expect(preview.untrusted[1]?.value).toMatch(/^q=x{30}\n\[truncated: showing 32 of 42 characters, sha256 [0-9a-f]{64}\]$/u);
    expect(preview.untrusted[2]?.value).toBe('Accept: application/json');
    expect(preview.untrusted[3]?.value).toContain('[truncated: showing 32 of');
  });

  it('adds a warning for an http host rule and for query placement, and renders text and form bodies', async () => {
    const queryPlaced = ctxWith({ secret: secretWith({ placement: { kind: 'query', name: 'key' } }) });
    const textPreview = value(await handlers.preview(queryPlaced, input({ host: 'plain.fake.test', method: 'PUT', body: { kind: 'text', value: 'hello', contentType: 'text/plain' } })));
    const formPreview = value(await handlers.preview(ctxWith(), input({ method: 'POST', query: [], headers: {}, body: { kind: 'form', fields: [['a', '1']] } })));

    expect(textPreview.block).toMatchObject({
      blocks: [
        { role: 'Secret', meta: { placement: 'query' } },
        { role: 'Host', id: 'plain.fake.test:80', meta: { scheme: 'http' } },
        { label: 'Method', value: 'PUT' },
        { label: 'request body bytes', value: 5 },
        { kind: 'text', label: 'Warning', value: 'this host rule uses http: the value travels without TLS' },
        { kind: 'text', label: 'Warning', value: "query placement: the value lands in the provider's URL logs" },
      ],
    });
    expect(textPreview.untrusted).toEqual([
      { label: 'Path', value: '/echo' },
      { label: 'Body', value: 'hello' },
    ]);
    expect(formPreview.untrusted).toEqual([
      { label: 'Path', value: '/echo' },
      { label: 'Body', value: 'a=1' },
    ]);
  });

  it('renders the status, scrub count, omitted body, kept headers and a capped body for the owner', async () => {
    const ctx = ctxWith();
    const shaped = (response: Record<string, JsonValue>) => ({ secret: {}, request: {}, response, egress: {} });

    expect(value(await descriptor.handlers.previewResult?.(ctx, shaped({ status: 404, headers: {}, body: null, bodyOmitted: { reason: 'too_large', bytesRead: 9 }, scrubbed: 0 })) ?? err(rateLimited()))).toEqual({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'text', label: 'Status', value: '404' },
          { kind: 'count', label: 'scrubbed', value: 0 },
          { kind: 'text', label: 'Body omitted', value: 'too_large (9 bytes read)' },
        ],
      },
      untrusted: [],
    });
    const withBody = value(
      await descriptor.handlers.previewResult?.(ctx, shaped({ status: 200, headers: { etag: '"a"' }, body: { encoding: 'json', value: { long: 'z'.repeat(40) } }, bodyOmitted: null, scrubbed: 1 })) ??
        err(rateLimited()),
    );
    expect(withBody.untrusted.map((entry) => entry.label)).toEqual(['Response headers', 'Response body']);
    expect(withBody.untrusted[0]?.value).toBe('etag: "a"');
    expect(withBody.untrusted[1]?.value).toContain('[truncated: showing 32 of');
    const textBody = value(await descriptor.handlers.previewResult?.(ctx, shaped({ status: 200, headers: {}, body: { encoding: 'text', value: 'ok' }, bodyOmitted: null, scrubbed: 0 })) ?? err(rateLimited()));
    expect(textBody.untrusted).toEqual([{ label: 'Response body', value: 'ok' }]);
    expect(refusal(await descriptor.handlers.previewResult?.(ctx, { response: 'nope' }) ?? ok(null))).toMatchObject({ code: 'validation' });
  });

  it('charges the credential and secret buckets in one call, sends once and returns the §3.36 result with the execution mode', async () => {
    const ctx = ctxWith({ executionMode: 'approval' });

    const result = value(await handlers.execute(ctx, input({ headers: { Accept: 'application/json' } }), anchor));

    expect(ctx.buckets).toEqual([`secret:${secretId}`]);
    expect(result).toMatchObject({
      secret: { id: secretId, version: 2, configVersion: 4, approvalPolicy: 'batch', executionMode: 'approval' },
      request: { method: 'GET', url: 'https://echo.fake.test/echo', headers: { accept: 'application/json', authorization: marker } },
      response: { status: 200, bodyOmitted: null },
      egress: { address: '192.0.43.11', port: 443, tls: 'TLSv1.3' },
    });
    expect(JSON.stringify(result)).not.toContain(token);
  });

  it('refuses before any bucket or send when the anchor is missing or differs, and when an auto item meets a batch secret', async () => {
    for (const pre of [null, { ...anchor, configVersion: 3 }, { ...anchor, hostRule: { ...anchor.hostRule, scheme: 'http' } }]) {
      const ctx = ctxWith();
      expect(refusal(await handlers.execute(ctx, input(), pre))).toMatchObject({ code: 'stale_target', reason: 'secret_config_changed', requestSent: false });
      expect(ctx.buckets).toEqual([]);
    }
    const auto = ctxWith({ executionMode: 'auto' });
    expect(refusal(await handlers.execute(auto, input(), anchor))).toMatchObject({ code: 'approval_required', reason: 'secret_policy_batch', requestSent: false });
    expect(auto.buckets).toEqual([]);
    const autoPolicy = ctxWith({ executionMode: 'auto', secret: secretWith({ approvalPolicy: 'auto' }) });
    expect(value(await handlers.execute(autoPolicy, input(), anchor))).toMatchObject({ secret: { approvalPolicy: 'auto', executionMode: 'auto' } });
  });

  it('fails with rate_limited and requestSent false when either bucket is exhausted', async () => {
    const credentialBucket = ctxWith({ secretBucket: err(rateLimited('Rate limit exceeded', { bucket: 'google_calls_per_minute' })) });
    const secretBucket = ctxWith({ secretBucket: err(rateLimited('Rate limit exceeded', { bucket: 'secret_calls_per_minute' })) });

    expect(refusal(await handlers.execute(credentialBucket, input(), anchor))).toMatchObject({ code: 'rate_limited', bucket: 'google_calls_per_minute', requestSent: false });
    expect(refusal(await handlers.execute(secretBucket, input(), anchor))).toMatchObject({ code: 'rate_limited', bucket: 'secret_calls_per_minute', requestSent: false });
  });

  it('leaves the credential outbound bucket unconsumed when the secret bucket refuses', async () => {
    const ctx = ctxWith({ secretBucket: err(rateLimited('Rate limit exceeded', { bucket: 'secret_calls_per_minute' })) });

    expect(refusal(await handlers.execute(ctx, input(), anchor))).toMatchObject({ code: 'rate_limited', requestSent: false });
    expect(ctx.buckets).toEqual([`secret:${secretId}`]);
  });

  it('keeps the scrubbed status and headers of a refused redirect as evidence and passes the send outcome through', async () => {
    const secret = secretWith();
    const redirecting: EgressPort = {
      send: () =>
        Promise.resolve({
          outcome: err({ code: 'egress_refused', message: 'The host redirected to another origin', details: { reason: 'cross_host_redirect', requestSent: true, locationHost: 'evil.example' } }),
          record: {
            secretId,
            secret: { id: secretId, version: 2, configVersion: 4, approvalPolicy: 'batch' },
            request: null,
            response: { status: 302, headers: { 'cache-control': 'no-store' }, body: null, bodyOmitted: null, scrubbed: 0 },
            egress: null,
            requestSent: true,
          },
        }),
    };
    const unrecorded: EgressPort = {
      send: () =>
        Promise.resolve({
          outcome: err({ code: 'provider_error', message: 'TLS verification failed' }),
          record: { secretId, secret: null, request: null, response: null, egress: null, requestSent: false },
        }),
    };

    expect(refusal(await handlers.execute(ctxWith({ secret, egress: redirecting }), input(), anchor))).toEqual({
      code: 'egress_refused',
      reason: 'cross_host_redirect',
      requestSent: true,
      locationHost: 'evil.example',
      response: { status: 302, headers: { 'cache-control': 'no-store' } },
    });
    expect(refusal(await handlers.execute(ctxWith({ secret, egress: unrecorded }), input(), anchor))).toEqual({ code: 'provider_error', requestSent: false });
  });

  it('never offers an undo handler', () => {
    expect(descriptor.handlers.undo).toBeUndefined();
    expect(descriptor.meta).toMatchObject({ id: 'http.request', custody: 'secrets', reversible: false });
  });

  it('labels the path constraint advisory in the operations catalog (§3.34)', () => {
    const [entry] = createOperationRegistry([descriptor]).listOperations();

    expect(entry?.constrainable.find((item) => item.path === 'path')).toEqual({
      path: 'path',
      advisory:
        'endpoints that carry the operation in the body (GraphQL, JSON-RPC, batch endpoints) are not bounded by a path constraint; the enforceable limit is the token scope at the provider',
    });
  });
});
