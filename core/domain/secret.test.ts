import { z } from 'zod';
import { describe, expect, it } from 'vitest';

import {
  hostNameSchema,
  secretSlugSchema,
  SecretHostRuleSchema,
  SecretPlacementSchema,
  SecretPoolSchema,
  SecretSchema,
  secretBindingWarnings,
  secretValueLength,
  SecretVersionSchema,
  validateSecretBinding,
  validateSecretValue,
  type SecretPlacement,
  type SecretValue,
} from './index.js';

const id = '00000000-0000-4000-8000-000000000001';
const now = '2026-11-13T08:00:00.000Z';
const token = (length: number, fill = 'a'): SecretValue => ({ kind: 'token', value: fill.repeat(length) });
const sixteen = 'abcdefghijklmnop';

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

const placements: Readonly<Record<string, SecretPlacement>> = {
  header: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  prefix: { kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'ApiKey ' },
  query: { kind: 'query', name: 'api_key' },
  basic: { kind: 'basic' },
  json_body: { kind: 'json_body', path: ['auth', 'token'] },
  cookie: { kind: 'cookie', name: 'session' },
};

const secret = {
  id,
  poolId: id,
  name: 'todoist',
  description: '',
  placement: placements.header,
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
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
};

const reasonOf = (placement: SecretPlacement | undefined, value: SecretValue): unknown => {
  if (placement === undefined) throw new Error('unknown placement');
  const result = validateSecretValue(placement, value);
  return result.ok ? 'ok' : z.object({ reason: z.string() }).parse(result.error.details).reason;
};

describe('secret domain model', () => {
  it('holds no plaintext value in any stored or returned schema field', () => {
    const forbidden = new Set(['value', 'password', 'plaintext', 'token', 'secret', 'secretValue', 'rawValue']);
    const schemas = [SecretPoolSchema, SecretSchema, SecretVersionSchema, SecretPlacementSchema, SecretHostRuleSchema];
    const names = schemas.flatMap((schema) => propertyNames(z.toJSONSchema(schema)));

    expect(names).toContain('valueCipher');
    expect(names).toContain('valueLength');
    expect(names.filter((name) => forbidden.has(name))).toEqual([]);
    expect(SecretVersionSchema.safeParse({
      secretId: id,
      version: 1,
      valueCipher: sixteen,
      valueLength: 16,
      createdAt: now,
      supersededAt: null,
      usableUntil: null,
      destroyedAt: null,
    }).success).toBe(false);
    expect(SecretSchema.safeParse({ ...secret, value: sixteen }).success).toBe(false);
    expect(SecretSchema.safeParse(secret).success).toBe(true);
  });

  it.each([
    ['a', true],
    ['personal-apis', true],
    ['0dev', true],
    ['a'.repeat(63), true],
    ['', false],
    ['-dev', false],
    ['Dev', false],
    ['dev_ops', false],
    ['dev/ops', false],
    ['a'.repeat(64), false],
  ])('applies the slug rule to %j', (name, valid) => {
    expect(secretSlugSchema.safeParse(name).success).toBe(valid);
    expect(SecretPoolSchema.safeParse({ id, name, description: '', createdAt: now, updatedAt: now }).success).toBe(valid);
  });

  it.each([
    ['api.todoist.com', true],
    ['xn--bcher-kva.example', true],
    ['a-b.example', true],
    ['API.todoist.com', false],
    ['localhost', false],
    ['1.2.3.4', false],
    ['10.0.0.1', false],
    ['[::1]', false],
    ['*.example.com', false],
    ['example.com.', false],
    ['-a.example', false],
    ['ab--cd.example', false],
    ['a'.repeat(64) + '.example', false],
    [`${'a.'.repeat(126)}com`, false],
  ])('accepts only lowercase DNS names in A-label form: %j', (host, valid) => {
    expect(hostNameSchema.safeParse(host).success).toBe(valid);
  });

  it.each([
    [{ host: 'api.github.com', scheme: 'https' }, true],
    [{ host: 'api.github.com', port: 8443, scheme: 'https' }, true],
    [{ host: 'api.github.com', scheme: 'http' }, true],
    [{ host: 'api.github.com', port: 0, scheme: 'https' }, false],
    [{ host: 'api.github.com', port: 65_536, scheme: 'https' }, false],
    [{ host: 'api.github.com', scheme: 'ftp' }, false],
    [{ host: 'api.github.com', scheme: 'https', path: '/' }, false],
  ])('validates host rule %j', (rule, valid) => {
    expect(SecretHostRuleSchema.safeParse(rule).success).toBe(valid);
  });

  const placementCases: readonly (readonly [unknown, boolean])[] = [
    ...Object.values(placements).map((placement) => [placement, true] as const),
    [{ kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, true],
    [{ kind: 'header', name: 'Authorization', scheme: 'token' }, true],
    [{ kind: 'header', name: 'Host', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'cookie', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'Proxy-Authorization', scheme: 'bearer' }, false],
    [{ kind: 'header', name: 'Transfer-Encoding', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'X-Forwarded-Host', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'X-HTTP-Method-Override', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'Range', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'Accept-Charset', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'Accept-Encoding', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'X Api', scheme: 'raw' }, false],
    [{ kind: 'header', name: 'X-Api-Key', scheme: 'prefix' }, false],
    [{ kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'a'.repeat(33) }, false],
    [{ kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'key\n' }, false],
    [{ kind: 'header', name: 'X-Api-Key', scheme: 'bearer', prefix: 'x' }, false],
    [{ kind: 'query', name: 'api key' }, false],
    [{ kind: 'basic', name: 'x' }, false],
    [{ kind: 'json_body', path: [] }, false],
    [{ kind: 'json_body', path: ['a', 'b', 'c', 'd', 'e'] }, false],
    [{ kind: 'json_body', path: ['__proto__'] }, false],
    [{ kind: 'cookie', name: 'a;b' }, false],
    [{ kind: 'signature' }, false],
  ];

  it.each(placementCases)('validates placement %j', (placement, valid) => {
    expect(SecretPlacementSchema.safeParse(placement).success).toBe(valid);
  });

  it.each([
    ['header', token(16), 'ok'],
    ['prefix', token(16), 'ok'],
    ['query', token(16), 'ok'],
    ['json_body', token(16), 'ok'],
    ['cookie', token(16), 'ok'],
    ['header', token(8192), 'ok'],
    ['header', token(15), 'secret_too_short'],
    ['query', token(15), 'secret_too_short'],
    ['json_body', token(0), 'secret_too_short'],
    ['cookie', token(15), 'secret_too_short'],
    ['header', token(8193), 'secret_too_long'],
    ['header', { kind: 'token', value: `${sixteen} x` }, 'value_not_encodable'],
    ['query', { kind: 'token', value: `${sixteen}\n` }, 'value_not_encodable'],
    ['json_body', { kind: 'token', value: `${sixteen}é` }, 'value_not_encodable'],
    ['header', { kind: 'token', value: `${sixteen};` }, 'ok'],
    ['query', { kind: 'token', value: `${sixteen};` }, 'ok'],
    ['cookie', { kind: 'token', value: `${sixteen};` }, 'value_not_encodable'],
    ['cookie', { kind: 'token', value: `${sixteen},` }, 'value_not_encodable'],
    ['cookie', { kind: 'token', value: `${sixteen}"` }, 'value_not_encodable'],
    ['cookie', { kind: 'token', value: `${sixteen}\\` }, 'value_not_encodable'],
    ['header', { kind: 'basic', username: 'me', password: sixteen }, 'value_not_encodable'],
    ['cookie', { kind: 'basic', username: 'me', password: sixteen }, 'value_not_encodable'],
    ['basic', { kind: 'basic', username: 'me', password: sixteen }, 'ok'],
    ['basic', { kind: 'basic', username: 'robot user', password: sixteen }, 'ok'],
    ['basic', token(16), 'value_not_encodable'],
    ['basic', { kind: 'basic', username: 'me', password: 'a'.repeat(15) }, 'secret_too_short'],
    ['basic', { kind: 'basic', username: 'me', password: 'a'.repeat(8193) }, 'secret_too_long'],
    ['basic', { kind: 'basic', username: 'me', password: `${sixteen}\t` }, 'value_not_encodable'],
    ['basic', { kind: 'basic', username: 'me:you', password: sixteen }, 'value_not_encodable'],
    ['basic', { kind: 'basic', username: '', password: sixteen }, 'value_not_encodable'],
    ['basic', { kind: 'basic', username: 'u'.repeat(257), password: sixteen }, 'value_not_encodable'],
    ['basic', { kind: 'basic', username: 'zoë', password: sixteen }, 'value_not_encodable'],
  ] as const)('applies the value rules to %s placement: %j -> %s', (kind, value, expected) => {
    expect(reasonOf(placements[kind], value)).toBe(expected);
  });

  it('refuses a value object carrying anything beyond its kind fields', () => {
    const withExtra = { kind: 'token' as const, value: sixteen, note: 'extra' };
    expect(validateSecretValue({ kind: 'query', name: 'key' }, withExtra)).toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('measures the secret part of a value in bytes', () => {
    expect(secretValueLength(token(20))).toBe(20);
    expect(secretValueLength({ kind: 'basic', username: 'someone', password: sixteen })).toBe(16);
  });
});

describe('secret binding rules', () => {
  const bearer: SecretPlacement = { kind: 'header', name: 'Authorization', scheme: 'bearer' };
  const binding = (extraRequestHeaders: readonly string[], placement: SecretPlacement = bearer) => ({
    placement,
    hosts: [{ host: 'api.example.com', scheme: 'https' as const }],
    extraRequestHeaders: [...extraRequestHeaders],
  });
  const bindingReason = (input: Parameters<typeof validateSecretBinding>[0]): string => {
    const result = validateSecretBinding(input);
    return result.ok ? 'ok' : z.object({ reason: z.string() }).parse(result.error.details).reason;
  };

  it.each([
    ['X-GitHub-Api-Version', 'ok'],
    ['X-Request-Tag', 'ok'],
    ['Authorization', 'forbidden_header'],
    ['proxy-authorization', 'forbidden_header'],
    ['Cookie', 'forbidden_header'],
    ['Host', 'forbidden_header'],
    ['connection', 'forbidden_header'],
    ['keep-alive', 'forbidden_header'],
    ['proxy-connection', 'forbidden_header'],
    ['te', 'forbidden_header'],
    ['trailer', 'forbidden_header'],
    ['Transfer-Encoding', 'forbidden_header'],
    ['upgrade', 'forbidden_header'],
    ['content-length', 'forbidden_header'],
    ['content-encoding', 'forbidden_header'],
    ['expect', 'forbidden_header'],
    ['forwarded', 'forbidden_header'],
    ['via', 'forbidden_header'],
    ['X-Forwarded-For', 'forbidden_header'],
    ['x-forwarded-host', 'forbidden_header'],
    ['x-real-ip', 'forbidden_header'],
    ['X-HTTP-Method-Override', 'forbidden_header'],
    ['x-http-method', 'forbidden_header'],
    ['x-method-override', 'forbidden_header'],
    ['X-Original-URL', 'forbidden_header'],
    ['x-rewrite-url', 'forbidden_header'],
    ['X-Override-Url', 'forbidden_header'],
    ['Range', 'forbidden_header'],
    ['if-range', 'forbidden_header'],
    ['Accept-Charset', 'forbidden_header'],
    ['accept-encoding', 'forbidden_header'],
    ['content-type', 'forbidden_header'],
    ['Accept', 'forbidden_header'],
  ])('admits or refuses the extra request header %s -> %s', (name, expected) => {
    expect(bindingReason(binding([name]))).toBe(expected);
  });

  it('refuses the placement header name as an extra request header, case-insensitively', () => {
    expect(bindingReason(binding(['x-api-key'], { kind: 'header', name: 'X-Api-Key', scheme: 'raw' }))).toBe('forbidden_header');
    expect(bindingReason(binding(['x-api-key'], { kind: 'query', name: 'x-api-key' }))).toBe('ok');
  });

  it('refuses repeated extra request headers and repeated host rules', () => {
    expect(bindingReason(binding(['X-One', 'x-one']))).toBe('duplicate_header');
    expect(
      bindingReason({
        ...binding([]),
        hosts: [
          { host: 'api.example.com', scheme: 'https' },
          { host: 'api.example.com', port: 443, scheme: 'https' },
        ],
      }),
    ).toBe('duplicate_host');
    expect(
      bindingReason({
        ...binding([]),
        hosts: [
          { host: 'api.example.com', scheme: 'https' },
          { host: 'api.example.com', scheme: 'http' },
        ],
      }),
    ).toBe('ok');
  });

  it('warns about query placement, http host rules and an auto policy', () => {
    expect(
      secretBindingWarnings({
        placement: { kind: 'query', name: 'key' },
        hosts: [
          { host: 'api.example.com', scheme: 'https' },
          { host: 'plain.example.com', scheme: 'http' },
          { host: 'alt.example.com', port: 8080, scheme: 'http' },
        ],
        approvalPolicy: 'auto',
      }).map((warning) => [warning.reason, warning.message]),
    ).toEqual([
      ['query_placement', "query placement: the value lands in the provider's URL logs"],
      ['insecure_transport', 'host plain.example.com:80 uses http: the value travels without TLS'],
      ['insecure_transport', 'host alt.example.com:8080 uses http: the value travels without TLS'],
      ['auto_policy', 'approval policy auto: an auto credential issued with allowHighRiskAuto runs calls without owner approval'],
    ]);
    expect(
      secretBindingWarnings({ placement: bearer, hosts: [{ host: 'api.example.com', scheme: 'https' }], approvalPolicy: 'batch' }),
    ).toEqual([]);
  });
});
