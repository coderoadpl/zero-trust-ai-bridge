import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { AppError, Result } from '#core/domain/index.js';

import { buildCallInput, jsonCallBody, parseCallMethod, parseCallUrl, parseFormFields, parseHeaderOptions } from './call-input.js';

const reasonOf = (result: Result<unknown, AppError>): string | undefined => {
  if (result.ok) throw new Error('expected a refusal');
  expect(result.error.code).toBe('validation');
  return z.looseObject({ reason: z.string() }).parse(result.error.details).reason;
};

describe('ztab call URL splitting', () => {
  it('splits host, explicit port, path and ordered query pairs, repeated names included', () => {
    expect(parseCallUrl('https://API.Example.com:8443/v1/items?b=2&a=1&b=3&q=a%20b+c')).toEqual({
      ok: true,
      value: { scheme: 'https', host: 'api.example.com', port: 8443, path: '/v1/items', query: [['b', '2'], ['a', '1'], ['b', '3'], ['q', 'a b c']] },
    });
  });

  it('leaves the port out when the URL has none or names the default one, and defaults the path to /', () => {
    expect(parseCallUrl('https://api.example.com:443')).toEqual({ ok: true, value: { scheme: 'https', host: 'api.example.com', path: '/', query: [] } });
    expect(parseCallUrl('http://api.example.com:80/v1/x?')).toEqual({ ok: true, value: { scheme: 'http', host: 'api.example.com', path: '/v1/x', query: [] } });
    expect(parseCallUrl('HTTPS://api.example.com:80/')).toEqual({ ok: true, value: { scheme: 'https', host: 'api.example.com', port: 80, path: '/', query: [] } });
    expect(parseCallUrl('http://api.example.com:443/')).toEqual({ ok: true, value: { scheme: 'http', host: 'api.example.com', port: 443, path: '/', query: [] } });
  });

  it('keeps the path exactly as written instead of normalising it', () => {
    expect(parseCallUrl('https://api.example.com/v1/a%20b/c')).toMatchObject({ ok: true, value: { path: '/v1/a%20b/c' } });
  });

  it.each([
    ['user information', 'https://user:pw@api.example.com/v1', 'userinfo_not_allowed'],
    ['an empty user information', 'https://@api.example.com/v1', 'userinfo_not_allowed'],
    ['a fragment', 'https://api.example.com/v1#section', 'fragment_not_allowed'],
    ['an empty fragment', 'https://api.example.com/v1#', 'fragment_not_allowed'],
    ['another scheme', 'ftp://api.example.com/v1', 'scheme_not_allowed'],
    ['a relative URL', '/v1/items', 'url_invalid'],
    ['a URL without a host', 'https:///v1', 'url_invalid'],
    ['a backslash in the authority', 'https://evil.example\\good.example/v1', 'url_invalid'],
    ['an IPv6 literal', 'https://[::1]/v1', 'url_invalid'],
    ['an empty port', 'https://api.example.com:/v1', 'url_invalid'],
    ['port zero', 'https://api.example.com:0/v1', 'url_invalid'],
    ['a port above 65535', 'https://api.example.com:70000/v1', 'url_invalid'],
    ['a dot-dot segment', 'https://api.example.com/v1/../admin', 'path_invalid'],
    ['an encoded slash', 'https://api.example.com/v1%2fadmin', 'path_invalid'],
    ['a raw space in the path', 'https://api.example.com/v1/a b', 'path_invalid'],
  ])('refuses %s locally', (_name, url, reason) => {
    expect(reasonOf(parseCallUrl(url))).toBe(reason);
  });
});

describe('ztab call options', () => {
  it('upper-cases the method and refuses one outside the six', () => {
    expect(parseCallMethod('get')).toEqual({ ok: true, value: 'GET' });
    expect(parseCallMethod('PATCH')).toEqual({ ok: true, value: 'PATCH' });
    expect(reasonOf(parseCallMethod('TRACE'))).toBe('method_invalid');
  });

  it('reads headers as Name: value with optional whitespace trimmed and refuses malformed or repeated names', () => {
    expect(parseHeaderOptions(['Accept: application/json', 'X-Trace:\t a b \t'])).toEqual({ ok: true, value: { Accept: 'application/json', 'X-Trace': 'a b' } });
    expect(parseHeaderOptions([])).toEqual({ ok: true, value: {} });
    expect(reasonOf(parseHeaderOptions(['NoColon']))).toBe('header_invalid');
    expect(reasonOf(parseHeaderOptions([': value']))).toBe('header_invalid');
    expect(reasonOf(parseHeaderOptions(['Accept: a', 'accept: b']))).toBe('duplicate_header');
  });

  it('reads form fields as name=value in order and refuses a field without a name', () => {
    expect(parseFormFields(['a=1', 'b=x=y', 'a='])).toEqual({ ok: true, value: [['a', '1'], ['b', 'x=y'], ['a', '']] });
    expect(reasonOf(parseFormFields(['=v']))).toBe('form_field_invalid');
    expect(reasonOf(parseFormFields(['novalue']))).toBe('form_field_invalid');
  });

  it('parses a JSON body and refuses text that is not JSON', () => {
    expect(jsonCallBody('{"title":"x","n":[1,2]}')).toEqual({ ok: true, value: { kind: 'json', value: { title: 'x', n: [1, 2] } } });
    expect(reasonOf(jsonCallBody('{nope'))).toBe('body_invalid');
  });
});

describe('ztab call input', () => {
  const noQuery: [string, string][] = [];
  const target = { scheme: 'https' as const, host: 'api.example.com', path: '/v1/items', query: noQuery };

  it('builds the http.request input with only the parts the caller gave', () => {
    expect(buildCallInput({ pool: 'personal-apis', secret: 'example-api', method: 'GET', target, headers: {}, body: null })).toEqual({
      ok: true,
      value: { pool: 'personal-apis', secret: 'example-api', method: 'GET', host: 'api.example.com', path: '/v1/items' },
    });
    expect(
      buildCallInput({
        pool: 'personal-apis',
        secret: 'example-api',
        method: 'POST',
        target: { ...target, port: 8443, query: [['a', '1']] },
        headers: { Accept: 'application/json' },
        body: { kind: 'form', fields: [['k', 'v']] },
      }),
    ).toEqual({
      ok: true,
      value: {
        pool: 'personal-apis',
        secret: 'example-api',
        method: 'POST',
        host: 'api.example.com',
        port: 8443,
        path: '/v1/items',
        query: [['a', '1']],
        headers: { Accept: 'application/json' },
        body: { kind: 'form', fields: [['k', 'v']] },
      },
    });
  });

  it('refuses a body on GET or HEAD and an input the operation schema refuses', () => {
    expect(reasonOf(buildCallInput({ pool: 'p', secret: 's', method: 'HEAD', target, headers: {}, body: { kind: 'json', value: {} } }))).toBe('body_not_allowed');
    const refused = buildCallInput({ pool: 'Not A Slug', secret: 's', method: 'GET', target: { ...target, host: '[::1]' }, headers: {}, body: null });
    expect(reasonOf(refused)).toBe('input_invalid');
    expect(refused.ok ? [] : z.looseObject({ issues: z.looseObject({ path: z.string() }).array() }).parse(refused.error.details).issues.map((issue) => issue.path)).toEqual(['pool', 'host']);
  });
});
