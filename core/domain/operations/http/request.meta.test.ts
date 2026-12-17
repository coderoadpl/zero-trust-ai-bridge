import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { compileGrantConstraints, type ConstraintPatternEngine } from '../../constraints.js';
import { httpRequestMeta } from './index.js';

const unusedPatternEngine: ConstraintPatternEngine = {
  compile: () => {
    throw new Error('unexpected pattern constraint');
  },
};

const valid = { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.com', path: '/api/v1/tasks' };

const inputKeys = (schema: unknown): readonly string[] => {
  if (schema instanceof z.ZodObject) return Object.entries(schema.shape).flatMap(([key, child]: [string, unknown]) => [key, ...inputKeys(child)]);
  if (schema instanceof z.ZodOptional || schema instanceof z.ZodNullable) return inputKeys(schema.unwrap());
  if (schema instanceof z.ZodArray) return inputKeys(schema.element);
  if (schema instanceof z.ZodUnion) return schema.options.flatMap((option: unknown) => inputKeys(option));
  if (schema instanceof z.ZodTuple) return schema.def.items.flatMap((item: unknown) => inputKeys(item));
  if (schema instanceof z.ZodRecord) return inputKeys(schema.valueType);
  return [];
};

describe('http.request meta', () => {
  it('names no placement target anywhere in its input (G15)', () => {
    const keys = new Set(inputKeys(httpRequestMeta.input));

    expect([...keys].sort()).toEqual(['body', 'contentType', 'fields', 'headers', 'host', 'kind', 'method', 'path', 'pool', 'port', 'query', 'secret', 'value']);
    expect([...keys].filter((key) => /placement|target|location|scheme|cookie|authori[sz]ation|prefix|inject/iu.test(key))).toEqual([]);
    expect(httpRequestMeta.input.safeParse(valid).success).toBe(true);
    for (const smuggled of [
      { placement: { kind: 'query', name: 'key' } },
      { placementName: 'x-api-key' },
      { scheme: 'http' },
      { url: 'https://evil.example/x' },
    ]) {
      expect(httpRequestMeta.input.safeParse({ ...valid, ...smuggled }).success).toBe(false);
    }
    expect(httpRequestMeta.input.safeParse({ ...valid, method: 'POST', body: { kind: 'json', value: {}, placement: 'x' } }).success).toBe(false);
  });

  it('is a secrets-custody irreversible operation whose pool and secret must be constrained', () => {
    expect(httpRequestMeta).toMatchObject({
      id: 'http.request',
      provider: 'http',
      custody: 'secrets',
      scopes: [],
      readOnly: false,
      reversible: false,
      idempotent: false,
      riskClass: 'irreversible',
      resourceAutoPolicy: true,
    });
    expect(httpRequestMeta.constrainable.filter((arg) => 'mustConstrain' in arg).map((arg) => arg.path)).toEqual(['pool', 'secret']);
    expect(httpRequestMeta.constrainable.map((arg) => arg.path)).toEqual(['pool', 'secret', 'method', 'host', 'port', 'path']);
  });

  it('parses the strict input shape of §3.34', () => {
    const parse = (overrides: Record<string, unknown>) => httpRequestMeta.input.safeParse({ ...valid, ...overrides }).success;

    expect(parse({ method: 'TRACE' })).toBe(false);
    expect(parse({ host: '10.0.0.1' })).toBe(false);
    expect(parse({ host: 'API.example.com' })).toBe(false);
    expect(parse({ port: 0 })).toBe(false);
    expect(parse({ port: 8443 })).toBe(true);
    expect(parse({ pool: 'Personal' })).toBe(false);
    expect(parse({ query: [['page', '2'], ['page', '3']] })).toBe(true);
    expect(parse({ query: [['', 'x']] })).toBe(false);
    expect(parse({ headers: { Accept: 'application/json' } })).toBe(true);
    expect(parse({ headers: { 'Bad Header': 'x' } })).toBe(false);
    expect(parse({ headers: { Accept: 'a\r\nX-Evil: 1' } })).toBe(false);
    expect(parse({ headers: { Accept: 'a\u0000' } })).toBe(false);
    expect(parse({ body: { kind: 'text', value: 'x', contentType: 'text/plain; charset=utf-8' } })).toBe(true);
    expect(parse({ body: { kind: 'text', value: 'x', contentType: 'text/plain\r\nX-Evil: 1' } })).toBe(false);
    expect(parse({ body: { kind: 'text', value: 'x', contentType: 'text' } })).toBe(false);
    expect(parse({ body: { kind: 'form', fields: [['a', 'b']] } })).toBe(true);
    expect(parse({ body: { kind: 'xml', value: '<a/>' } })).toBe(false);
  });

  it.each([
    ['a dot-dot segment', '/a/../b'],
    ['the path that a dot-dot segment normalises away', '/repos/me/a/../../other'],
    ['a semicolon', '/a;x'],
    ['an encoded slash', '/a%2Fb'],
    ['an authority', '//evil.example/x'],
  ])('refuses %s in the input schema with the §3.32 path rules', (_name, path) => {
    const parsed = httpRequestMeta.input.safeParse({ ...valid, path });

    expect(parsed.success).toBe(false);
    expect(parsed.error?.issues.map((issue) => ({ path: issue.path, message: issue.message }))).toEqual([{ path: ['path'], message: 'path_invalid' }]);
  });

  it('warns at issuance that a path constraint is advisory for endpoints that carry the operation in the body (§3.34)', () => {
    const compiled = compileGrantConstraints(
      {
        operationId: 'http.request',
        constraints: {
          pool: { kind: 'exact', value: 'personal-apis', required: true },
          secret: { kind: 'exact', value: 'todoist', required: true },
          path: { kind: 'exact', value: '/api/v1/tasks' },
        },
      },
      { constrainable: [...httpRequestMeta.constrainable] },
      unusedPatternEngine,
    );

    expect(compiled.ok && compiled.value.warnings).toEqual([
      {
        path: 'path',
        reason: 'advisory_constraint',
        message:
          'path is advisory only; endpoints that carry the operation in the body (GraphQL, JSON-RPC, batch endpoints) are not bounded by a path constraint; the enforceable limit is the token scope at the provider',
      },
    ]);
  });

  it('keeps a §3.32-conforming path in the input schema', () => {
    expect(httpRequestMeta.input.safeParse({ ...valid, path: "/.well-known/a-b_c.d~e!f$g&h'i(j)k*l+m,n=o:p@q/%41" }).success).toBe(true);
  });
});
