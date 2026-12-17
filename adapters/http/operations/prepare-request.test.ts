import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { hostRulePort, type AppError, type Result, type Secret, type SecretHostRule } from '#core/domain/index.js';

import { isRequestPath } from '#core/domain/operations/http/index.js';

import { placedValue } from '../placement.js';
import { prepareRequest, type PreparedHttpRequest, type SecretRequestBinding } from './prepare-request.js';

const marker = '[ztab-secret:apis/todoist]';

const bindingWith = (secret: Partial<SecretRequestBinding['secret']> = {}): SecretRequestBinding => ({
  pool: 'apis',
  secret: {
    name: 'todoist',
    placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
    hosts: [{ host: 'api.example.com', scheme: 'https' }],
    extraRequestHeaders: ['X-Api-Version'],
    configVersion: 3,
    ...secret,
  },
});

const base = { pool: 'apis', secret: 'todoist', method: 'GET', host: 'api.example.com', path: '/api/v1/tasks' };

const limits = { maxRequestBytes: 1024 };

const prepare = (overrides: Record<string, unknown> = {}, secret: Partial<SecretRequestBinding['secret']> = {}, maxRequestBytes = limits.maxRequestBytes) =>
  prepareRequest({ ...base, ...overrides }, bindingWith(secret), { maxRequestBytes });

const reasonSchema = z.object({ reason: z.string() }).loose();

const refusal = (result: Result<PreparedHttpRequest, AppError>): { code: string; reason: string } => {
  if (result.ok) throw new Error('expected a refusal');
  return { code: result.error.code, reason: reasonSchema.parse(result.error.details).reason };
};

const prepared = (result: Result<PreparedHttpRequest, AppError>): PreparedHttpRequest => {
  if (!result.ok) throw new Error(`expected a prepared request, got ${result.error.code}`);
  return result.value;
};

describe('prepareRequest', () => {
  it('builds the request from the matching host rule and the typed input, carrying only the marker', () => {
    const result = prepared(
      prepare({
        method: 'POST',
        query: [['filter', 'today & tomorrow'], ['filter', 'p1']],
        headers: { Accept: 'application/json', 'X-Api-Version': '2' },
        body: { kind: 'json', value: { content: 'buy milk' } },
      }),
    );

    expect(result.request).toEqual({
      configVersion: 3,
      method: 'POST',
      scheme: 'https',
      host: 'api.example.com',
      port: 443,
      path: '/api/v1/tasks',
      query: [['filter', 'today & tomorrow'], ['filter', 'p1']],
      headers: [['Accept', 'application/json'], ['X-Api-Version', '2']],
      body: { kind: 'json', value: { content: 'buy milk' } },
    });
    expect(result.url).toBe('https://api.example.com/api/v1/tasks?filter=today%20%26%20tomorrow&filter=p1');
    expect(result.placement).toEqual({ marker, target: { slot: 'header', name: 'authorization', prefix: 'Bearer ', encoding: 'raw' } });
    expect(result.bodyBytes).toBe(Buffer.byteLength('{"content":"buy milk"}'));
  });

  it('refuses malformed input and a request naming another secret', () => {
    expect(refusal(prepare({ method: 'TRACE' }))).toEqual({ code: 'validation', reason: 'input_invalid' });
    expect(refusal(prepare({ placement: { kind: 'query', name: 'key' } }))).toEqual({ code: 'validation', reason: 'input_invalid' });
    expect(refusal(prepare({ secret: 'github' }))).toEqual({ code: 'validation', reason: 'secret_mismatch' });
    expect(refusal(prepare({ pool: 'dev' }))).toEqual({ code: 'validation', reason: 'secret_mismatch' });
  });

  describe('host rules', () => {
    const hosts: SecretHostRule[] = [
      { host: 'api.example.com', scheme: 'https' },
      { host: 'api.example.com', port: 8443, scheme: 'https' },
      { host: 'plain.example.com', scheme: 'http' },
      { host: 'both.example.com', scheme: 'http' },
      { host: 'both.example.com', scheme: 'https' },
      { host: 'odd.example.com', port: 9443, scheme: 'https' },
    ];

    it.each([
      ['the default https port', { host: 'api.example.com' }, 'https://api.example.com/api/v1/tasks', 443],
      ['an explicit default port', { host: 'api.example.com', port: 443 }, 'https://api.example.com/api/v1/tasks', 443],
      ['a non-default port rule', { host: 'api.example.com', port: 8443 }, 'https://api.example.com:8443/api/v1/tasks', 8443],
      ['an http rule on port 80', { host: 'plain.example.com' }, 'http://plain.example.com/api/v1/tasks', 80],
      ['https over http when both rules match an absent port', { host: 'both.example.com' }, 'https://both.example.com/api/v1/tasks', 443],
      ['the http rule of a host with both when port 80 is named', { host: 'both.example.com', port: 80 }, 'http://both.example.com/api/v1/tasks', 80],
    ] as const)('matches %s', (_name, target, url, port) => {
      const result = prepared(prepare(target, { hosts }));

      expect(result.url).toBe(url);
      expect(result.request.port).toBe(port);
    });

    it.each([
      ['an unlisted host', { host: 'evil.example.com' }],
      ['an unlisted port', { host: 'api.example.com', port: 444 }],
      ['an absent port where the only rule is not on the default port', { host: 'odd.example.com' }],
      ['the https port on an http-only host', { host: 'plain.example.com', port: 443 }],
    ] as const)('refuses %s with host_not_allowed', (_name, target) => {
      expect(refusal(prepare(target, { hosts }))).toEqual({ code: 'constraint_violation', reason: 'host_not_allowed' });
    });
  });

  describe('paths (§3.32)', () => {
    it.each([
      ['a dot segment', '/a/./b'],
      ['a trailing dot segment', '/a/.'],
      ['a dot-dot segment', '/repos/me/a/../../other'],
      ['a leading dot-dot', '/..'],
      ['the Tomcat dot-dot-semicolon form', '/a/..;/b'],
      ['a segment starting with dot-dot', '/a/..hidden'],
      ['a semicolon', '/a;jsessionid=1'],
      ['a lowercase encoded dot', '/a/%2e%2e/b'],
      ['an uppercase encoded dot', '/a/%2E/b'],
      ['an uppercase encoded slash', '/a%2Fb'],
      ['a lowercase encoded slash', '/a%2fb'],
      ['an encoded backslash', '/a%5Cb'],
      ['a backslash', '/a\\b'],
      ['an authority', '//evil.example/x'],
      ['a space', '/a b'],
      ['a tab', '/a\tb'],
      ['a newline', '/a\nb'],
      ['a question mark', '/a?x=1'],
      ['a hash', '/a#x'],
      ['a double quote', '/a"b'],
      ['angle brackets', '/a<b>'],
      ['braces', '/a{b}'],
      ['a pipe', '/a|b'],
      ['a caret', '/a^b'],
      ['a backtick', '/a`b'],
      ['square brackets', '/a[0]'],
      ['a non-ASCII character', '/café'],
      ['a control character', '/a\u0001'],
      ['a broken percent escape', '/a%zz'],
      ['a relative path', 'api/v1'],
    ])('refuses %s with path_invalid', (_name, path) => {
      expect(isRequestPath(path)).toBe(false);
      expect(refusal(prepare({ path }))).toEqual({ code: 'validation', reason: 'path_invalid' });
    });

    it.each([
      ['the root', '/'],
      ['a plain path', '/api/v1/tasks'],
      ['every pchar character', "/a-b_c.d~e!f$g&h'i(j)k*l+m,n=o:p@q"],
      ['percent-encoded octets', '/%41%7e%20'],
      ['a dot-prefixed name', '/.well-known/x'],
      ['an empty inner segment', '/a//b'],
      ['a trailing slash', '/repos/me/a/'],
    ])('keeps %s byte for byte', (_name, path) => {
      expect(isRequestPath(path)).toBe(true);
      const result = prepared(prepare({ path }));
      expect(result.request.path).toBe(path);
      expect(new URL(result.url).pathname).toBe(path);
    });
  });

  describe('bodies', () => {
    it('refuses a body on GET and HEAD', () => {
      expect(refusal(prepare({ body: { kind: 'json', value: {} } }))).toEqual({ code: 'validation', reason: 'body_not_allowed' });
      expect(refusal(prepare({ method: 'HEAD', body: { kind: 'text', value: 'x', contentType: 'text/plain' } }))).toEqual({
        code: 'validation',
        reason: 'body_not_allowed',
      });
    });

    it('caps the serialised body at the configured byte limit, counting UTF-8 bytes', () => {
      const atLimit = { kind: 'text', value: 'x'.repeat(16), contentType: 'text/plain' };
      expect(prepared(prepare({ method: 'POST', body: atLimit }, {}, 16)).bodyBytes).toBe(16);
      expect(refusal(prepare({ method: 'POST', body: { ...atLimit, value: 'x'.repeat(17) } }, {}, 16))).toEqual({
        code: 'validation',
        reason: 'request_too_large',
      });
      expect(refusal(prepare({ method: 'POST', body: { ...atLimit, value: 'ż'.repeat(9) } }, {}, 16))).toEqual({
        code: 'validation',
        reason: 'request_too_large',
      });
      expect(refusal(prepare({ method: 'PUT', body: { kind: 'form', fields: [['a', 'b'.repeat(20)]] } }, {}, 16))).toEqual({
        code: 'validation',
        reason: 'request_too_large',
      });
      expect(prepared(prepare({ method: 'PATCH', body: { kind: 'form', fields: [['name', 'a b'], ['tag', 'x&y']] } })).bodyBytes).toBe(
        'name=a+b&tag=x%26y'.length,
      );
    });

    it('counts the marker in place of the value for a json_body placement; the egress caps the body again with the value placed', () => {
      const placement: Secret['placement'] = { kind: 'json_body', path: ['auth', 'token'] };
      const result = prepared(prepare({ method: 'POST', body: { kind: 'json', value: { auth: { scope: 'read' } } } }, { placement }));

      expect(result.bodyBytes).toBe(Buffer.byteLength(JSON.stringify({ auth: { scope: 'read', token: marker } })));
      expect(result.request.body).toEqual({ kind: 'json', value: { auth: { scope: 'read' } } });
      expect(result.placement).toEqual({ marker, target: { slot: 'json_body', path: ['auth', 'token'] } });
    });
  });

  describe('agent headers (§3.31)', () => {
    it.each([
      ['accept', { Accept: 'application/vnd.github+json' }],
      ['accept-language', { 'Accept-Language': 'pl' }],
      ['if-match', { 'If-Match': '"abc"' }],
      ['if-none-match', { 'if-none-match': '"abc"' }],
      ['user-agent', { 'User-Agent': 'agent/1' }],
      ['an owner-admitted extra header', { 'x-api-version': '2' }],
    ])('admits %s', (_name, headers) => {
      expect(prepared(prepare({ headers })).request.headers).toEqual(Object.entries(headers));
    });

    it.each([
      ['range', { Range: 'bytes=0-4' }],
      ['if-range', { 'If-Range': '"abc"' }],
      ['accept-charset', { 'Accept-Charset': 'utf-16' }],
      ['accept-encoding', { 'Accept-Encoding': 'identity' }],
      ['x-http-method-override', { 'X-HTTP-Method-Override': 'DELETE' }],
      ['x-http-method', { 'X-Http-Method': 'DELETE' }],
      ['x-method-override', { 'X-Method-Override': 'DELETE' }],
      ['an unlisted name', { 'X-Debug': '1' }],
      ['cookie', { Cookie: 'a=b' }],
      ['host', { Host: 'evil.example.com' }],
      ['x-forwarded-for', { 'X-Forwarded-For': '127.0.0.1' }],
      ['content-length', { 'Content-Length': '0' }],
      ['a value outside visible ASCII', { Accept: '€' }],
      ['a DEL in a value', { 'User-Agent': 'agent\u007f' }],
    ])('refuses %s with forbidden_header', (_name, headers) => {
      expect(refusal(prepare({ headers }))).toEqual({ code: 'validation', reason: 'forbidden_header' });
    });

    it.each([
      ['x-original-url', 'X-Original-URL'],
      ['x-rewrite-url', 'X-Rewrite-URL'],
      ['x-override-url', 'X-Override-URL'],
      ['x-http-method-override', 'X-HTTP-Method-Override'],
    ])('refuses the path or method override %s even when a stored binding lists it as an extra header', (_name, header) => {
      expect(refusal(prepare({ headers: { [header]: '/admin' } }, { extraRequestHeaders: [header] }))).toEqual({
        code: 'validation',
        reason: 'forbidden_header',
      });
    });

    it('refuses an Authorization header even when the placement is not a header', () => {
      expect(refusal(prepare({ headers: { Authorization: 'Bearer mine' } }, { placement: { kind: 'query', name: 'key' } }))).toEqual({
        code: 'validation',
        reason: 'forbidden_header',
      });
    });

    it('refuses two names that are equal case-insensitively with duplicate_header', () => {
      expect(refusal(prepare({ headers: { Accept: 'a', accept: 'b' } }))).toEqual({ code: 'validation', reason: 'duplicate_header' });
    });

    it('refuses more than 32 headers or more than 8 KiB of headers', () => {
      const many = Object.fromEntries(Array.from({ length: 33 }, (_, index) => [`X-H${String(index)}`, 'v']));
      expect(refusal(prepare({ headers: many }))).toEqual({ code: 'validation', reason: 'headers_too_large' });
      expect(refusal(prepare({ headers: { Accept: 'a'.repeat(8187) } }))).toEqual({ code: 'validation', reason: 'headers_too_large' });
      expect(prepared(prepare({ headers: { Accept: 'a'.repeat(8186) } })).request.headers).toHaveLength(1);
    });

    it.each([
      ['application/json for a JSON body', 'POST', { kind: 'json', value: {} }, 'application/json', true],
      ['a +json type with parameters for a JSON body', 'PATCH', { kind: 'json', value: {} }, 'application/merge-patch+json; charset=utf-8', true],
      ['a form type for a form body', 'POST', { kind: 'form', fields: [] }, 'application/x-www-form-urlencoded', true],
      ['the body content type for a text body, case-insensitively', 'PUT', { kind: 'text', value: 'x', contentType: 'text/plain; charset=utf-8' }, 'Text/Plain; Charset=UTF-8', true],
      ['text/plain for a JSON body', 'POST', { kind: 'json', value: {} }, 'text/plain', false],
      ['application/jsonp for a JSON body', 'POST', { kind: 'json', value: {} }, 'application/jsonp', false],
      ['a JSON type for a form body', 'POST', { kind: 'form', fields: [] }, 'application/json', false],
      ['another type for a text body', 'PUT', { kind: 'text', value: 'x', contentType: 'text/plain' }, 'text/html', false],
    ] as const)('checks the content type: %s', (_name, method, body, contentType, admitted) => {
      const result = prepare({ method, body, headers: { 'Content-Type': contentType } });
      if (admitted) expect(prepared(result).request.headers).toEqual([['Content-Type', contentType]]);
      else expect(refusal(result)).toEqual({ code: 'validation', reason: 'content_type_mismatch' });
    });

    it('refuses a content type without a body', () => {
      expect(refusal(prepare({ method: 'DELETE', headers: { 'Content-Type': 'application/json' } }))).toEqual({
        code: 'validation',
        reason: 'forbidden_header',
      });
    });
  });

  describe('placement (§3.31)', () => {
    it.each([
      ['a bearer header', { kind: 'header', name: 'Authorization', scheme: 'bearer' }, { slot: 'header', name: 'authorization', prefix: 'Bearer ', encoding: 'raw' }],
      ['a token header', { kind: 'header', name: 'Authorization', scheme: 'token' }, { slot: 'header', name: 'authorization', prefix: 'token ', encoding: 'raw' }],
      ['a raw header', { kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, { slot: 'header', name: 'x-api-key', prefix: '', encoding: 'raw' }],
      ['a prefixed header', { kind: 'header', name: 'Authorization', scheme: 'prefix', prefix: 'Key=' }, { slot: 'header', name: 'authorization', prefix: 'Key=', encoding: 'raw' }],
      ['a query parameter', { kind: 'query', name: 'api_key' }, { slot: 'query', name: 'api_key' }],
      ['basic authentication', { kind: 'basic' }, { slot: 'header', name: 'authorization', prefix: 'Basic ', encoding: 'basic' }],
      ['a cookie', { kind: 'cookie', name: 'session' }, { slot: 'header', name: 'cookie', prefix: 'session=', encoding: 'raw' }],
    ] as const)('plans %s with the marker and never a value', (_name, placement, target) => {
      const result = prepared(prepare({ query: [['page', '2']] }, { placement }));

      expect(result.placement).toEqual({ marker, target });
      expect(result.request).not.toHaveProperty('placement');
      if (placement.kind === 'query') expect(result.url).toBe(`https://api.example.com/api/v1/tasks?page=2&api_key=${marker}`);
      else expect(result.url).toBe('https://api.example.com/api/v1/tasks?page=2');
    });

    it('plans a json_body placement into a POST body, creating intermediate objects', () => {
      const result = prepared(
        prepare({ method: 'POST', body: { kind: 'json', value: { q: 1 } } }, { placement: { kind: 'json_body', path: ['auth', 'credentials', 'token'] } }),
      );

      expect(result.placement.target).toEqual({ slot: 'json_body', path: ['auth', 'credentials', 'token'] });
      expect(result.bodyBytes).toBe(Buffer.byteLength(JSON.stringify({ q: 1, auth: { credentials: { token: marker } } })));
    });

    it('applies the value only through the plan, in the encoding of each kind', () => {
      const token = { kind: 'token', value: 'tok_live_9f8e7d6c5b4a3210' } as const;
      const basic = { kind: 'basic', username: 'robot', password: 'p4ssw0rd-0123456789' } as const;
      const planFor = (placement: Secret['placement']) => prepared(prepare(placement.kind === 'json_body' ? { method: 'POST', body: { kind: 'json', value: {} } } : {}, { placement })).placement;

      expect(placedValue(planFor({ kind: 'header', name: 'Authorization', scheme: 'bearer' }), token)).toBe(`Bearer ${token.value}`);
      expect(placedValue(planFor({ kind: 'cookie', name: 'session' }), token)).toBe(`session=${token.value}`);
      expect(placedValue(planFor({ kind: 'query', name: 'key' }), token)).toBe(token.value);
      expect(placedValue(planFor({ kind: 'json_body', path: ['token'] }), token)).toBe(token.value);
      expect(placedValue(planFor({ kind: 'basic' }), basic)).toBe(`Basic ${Buffer.from('robot:p4ssw0rd-0123456789').toString('base64')}`);
      expect(placedValue(planFor({ kind: 'basic' }), token)).toBeNull();
      expect(placedValue(planFor({ kind: 'header', name: 'X-Api-Key', scheme: 'raw' }), basic)).toBeNull();
    });

    const collisions: readonly (readonly [string, Record<string, unknown>, Secret['placement'], string])[] = [
      ['a header named like the header placement', { headers: { authorization: 'Bearer mine' } }, { kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'placement_collision'],
      ['a header named like a custom header placement in another case', { headers: { 'X-API-KEY': 'mine' } }, { kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, 'placement_collision'],
      ['a header the owner admitted that is also the placement', { headers: { 'X-Api-Version': 'mine' } }, { kind: 'header', name: 'X-Api-Version', scheme: 'raw' }, 'placement_collision'],
      ['a query pair named like the query placement', { query: [['api_key', 'mine']] }, { kind: 'query', name: 'api_key' }, 'placement_collision'],
      ['a query pair named like the query placement in another case', { query: [['API_KEY', 'mine']] }, { kind: 'query', name: 'api_key' }, 'placement_collision'],
      ['a form field named like the query placement', { method: 'POST', body: { kind: 'form', fields: [['api_key', 'mine']] } }, { kind: 'query', name: 'api_key' }, 'placement_collision'],
      ...['api.key', 'api key', 'api[key', 'api_key[]', 'api_key[0]', ' api_key'].map(
        (field) => [`the form field ${JSON.stringify(field)} that a host reads as the query placement`, { method: 'POST', body: { kind: 'form', fields: [[field, 'mine']] } }, { kind: 'query', name: 'api_key' }, 'placement_collision'] as const,
      ),
      ['the query pair "api.key" that a host reads as the query placement', { query: [['api.key', 'mine']] }, { kind: 'query', name: 'api_key' }, 'placement_collision'],
      ...['apikey', 'api-key', 'apiKey'].flatMap((name) => [
        [`the look-alike query pair ${JSON.stringify(name)} beside the query placement`, { query: [[name, 'mine']] }, { kind: 'query', name: 'api_key' }, 'placement_collision'] as const,
        [`the look-alike form field ${JSON.stringify(name)} beside the query placement`, { method: 'POST', body: { kind: 'form', fields: [[name, 'mine']] } }, { kind: 'query', name: 'api_key' }, 'placement_collision'] as const,
      ]),
      ['the form field "Api.Key[x]" against a query placement with a dot', { method: 'POST', body: { kind: 'form', fields: [['Api.Key[x]', 'mine']] } }, { kind: 'query', name: 'api.key' }, 'placement_collision'],
      ['a top-level JSON key named like the query placement',{ method: 'POST', body: { kind: 'json', value: { Api_Key: 'mine' } } }, { kind: 'query', name: 'api_key' }, 'placement_collision'],
      ['a form-encoded text body under a query placement', { method: 'POST', body: { kind: 'text', value: 'api_key=mine', contentType: 'application/x-www-form-urlencoded' } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'],
      ['a multipart text body under a query placement', { method: 'POST', body: { kind: 'text', value: '--b\r\nContent-Disposition: form-data; name="api_key"\r\n\r\nmine\r\n--b--', contentType: 'multipart/form-data; boundary=b' } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'],
      ['a JSON text body under a query placement', { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType: 'application/json' } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'],
      ['a +json text body under a query placement', { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType: 'application/merge-patch+json' } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'],
      ['a JSON text body with a parameter and mixed case under a query placement', { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType: 'Application/JSON; charset=utf-8' } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'],
      ...['text/json', 'text/x-json', 'application/jsonrequest', 'text/vnd.api+json', 'text/plain; x="/json"', 'text/plain; x=a+json', 'application/xml', 'text/x-www-form-urlencoded', 'text/plain; charset=iso-8859-1', 'text/plain; charset=utf-8; x=1'].map(
        (contentType) => [`a ${contentType} text body under a query placement`, { method: 'POST', body: { kind: 'text', value: '{"api_key":"mine"}', contentType } }, { kind: 'query', name: 'api_key' }, 'body_not_allowed'] as const,
      ),
      ['an Authorization header with basic placement', { headers: { Authorization: 'Basic bWU6cHc=' } }, { kind: 'basic' }, 'forbidden_header'],
      ['a Cookie header with cookie placement', { headers: { Cookie: 'session=mine' } }, { kind: 'cookie', name: 'session' }, 'forbidden_header'],
      ['json_body placement on a GET', {}, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement without a body', { method: 'POST' }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement with a text body', { method: 'POST', body: { kind: 'text', value: 'x', contentType: 'text/plain' } }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement with a form body', { method: 'POST', body: { kind: 'form', fields: [] } }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement with an array body', { method: 'POST', body: { kind: 'json', value: [1] } }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement with a scalar body', { method: 'POST', body: { kind: 'json', value: 'x' } }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement with a null body', { method: 'POST', body: { kind: 'json', value: null } }, { kind: 'json_body', path: ['token'] }, 'body_not_allowed'],
      ['json_body placement over an existing field', { method: 'POST', body: { kind: 'json', value: { token: 'mine' } } }, { kind: 'json_body', path: ['token'] }, 'placement_collision'],
      ['json_body placement over a field differing only in case', { method: 'POST', body: { kind: 'json', value: { Token: 'mine' } } }, { kind: 'json_body', path: ['token'] }, 'placement_collision'],
      ['json_body placement through a non-object', { method: 'POST', body: { kind: 'json', value: { auth: 'x' } } }, { kind: 'json_body', path: ['auth', 'token'] }, 'placement_collision'],
      ['json_body placement through an intermediate key differing only in case', { method: 'POST', body: { kind: 'json', value: { Auth: {} } } }, { kind: 'json_body', path: ['auth', 'token'] }, 'placement_collision'],
      ['json_body placement through an array', { method: 'POST', body: { kind: 'json', value: { auth: [] } } }, { kind: 'json_body', path: ['auth', 'token'] }, 'placement_collision'],
      ['a query pair named like a one-key json_body placement', { method: 'POST', query: [['Token', 'mine']], body: { kind: 'json', value: {} } }, { kind: 'json_body', path: ['token'] }, 'placement_collision'],
    ];

    it.each(collisions)('refuses %s', (_name, overrides, placement, reason) => {
      expect(refusal(prepare(overrides, { placement }))).toEqual({ code: 'validation', reason });
    });

    it.each([
      ['a text/plain body under a query placement', { kind: 'query', name: 'api_key' }, 'text/plain'],
      ['a mixed-case text/plain body with a UTF-8 charset under a query placement', { kind: 'query', name: 'api_key' }, 'Text/Plain; Charset=UTF-8'],
      ['a text/plain body with a US-ASCII charset under a query placement', { kind: 'query', name: 'api_key' }, 'text/plain;charset=us-ascii'],
      ['a JSON text body under a header placement', { kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'application/json'],
      ['a text/json body under a header placement', { kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'text/json'],
      ['an XML text body under a header placement', { kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'application/xml'],
      ['a form-encoded text body under a header placement', { kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'application/x-www-form-urlencoded'],
    ] as const)('keeps %s', (_name, placement, contentType) => {
      const body = { kind: 'text', value: 'api_key=mine', contentType };

      expect(prepared(prepare({ method: 'POST', body }, { placement })).request.body).toEqual(body);
    });

    it('keeps a text/plain body whose content type the agent also names in a header under a query placement', () => {
      const body = { kind: 'text', value: 'api_key=mine', contentType: 'text/plain; charset=utf-8' };

      expect(prepared(prepare({ method: 'POST', headers: { 'Content-Type': 'Text/Plain; Charset=UTF-8' }, body }, { placement: { kind: 'query', name: 'api_key' } })).request.body).toEqual(body);
    });

    it('keeps a JSON array body and a form body without the field under a query placement', () => {
      const placement: Secret['placement'] = { kind: 'query', name: 'api_key' };

      expect(prepared(prepare({ method: 'POST', body: { kind: 'json', value: [{ api_key: 'x' }] } }, { placement })).request.body).toEqual({
        kind: 'json',
        value: [{ api_key: 'x' }],
      });
      expect(prepared(prepare({ method: 'POST', body: { kind: 'form', fields: [['name', 'x']] } }, { placement })).request.body).toEqual({
        kind: 'form',
        fields: [['name', 'x']],
      });
    });

    it('keeps agent fields that only share a prefix with the placement target', () => {
      expect(prepared(prepare({ query: [['api_key_hint', 'x']] }, { placement: { kind: 'query', name: 'api_key' } })).url).toBe(
        `https://api.example.com/api/v1/tasks?api_key_hint=x&api_key=${marker}`,
      );
      expect(prepared(prepare({ query: [['api_key2', 'x']] }, { placement: { kind: 'query', name: 'api_key' } })).url).toBe(`https://api.example.com/api/v1/tasks?api_key2=x&api_key=${marker}`);
      expect(prepared(prepare({ method: 'POST', body: { kind: 'form', fields: [['xapi_key', 'x'], ['api', 'y']] } }, { placement: { kind: 'query', name: 'api_key' } })).request.body).toEqual({
        kind: 'form',
        fields: [['xapi_key', 'x'], ['api', 'y']],
      });
      expect(
        prepared(prepare({ method: 'POST', query: [['token', 'x']], body: { kind: 'json', value: { auth: {} } } }, { placement: { kind: 'json_body', path: ['auth', 'token'] } }))
          .bodyBytes,
      ).toBe(Buffer.byteLength(JSON.stringify({ auth: { token: marker } })));
    });
  });
});

const randomSource = (seed: number) => {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
  const int = (min: number, max: number): number => min + Math.floor(next() * (max - min + 1));
  const pick = <Item>(items: readonly Item[]): Item => {
    const item = items[int(0, items.length - 1)];
    if (item === undefined) throw new Error('empty choice');
    return item;
  };
  return { int, pick, chance: (probability: number): boolean => next() < probability };
};

type Random = ReturnType<typeof randomSource>;

const PCHAR = Array.from("ABCXYZabcxyz0189-._~!$&'()*+,=:@");
const HOSTILE = ['..', '.', '..;', ';', '%2e', '%2E%2e', '%2F', '%5c', '\\', '?', '#', ' ', '\t', '//evil.example', '%', '[', 'é', '\u0000'];
const ESCAPES = ['%41', '%7e', '%20', '%C3%A9', '%3F', '%23'];

const segment = (random: Random): string => {
  if (random.chance(0.08)) return random.pick(HOSTILE);
  return Array.from({ length: random.int(0, 8) }, () => (random.chance(0.15) ? random.pick(ESCAPES) : random.pick(PCHAR))).join('');
};

const generatedPath = (random: Random): string => {
  const path = `/${Array.from({ length: random.int(1, 5) }, () => segment(random)).join('/')}`;
  return random.chance(0.05) ? path.slice(1) : path;
};

const propertyHosts: SecretHostRule[] = [
  { host: 'api.example.com', scheme: 'https' },
  { host: 'api.example.com', port: 8443, scheme: 'https' },
  { host: 'plain.example.com', scheme: 'http' },
  { host: 'alt.example.com', port: 8080, scheme: 'http' },
];

describe('prepareRequest property', () => {
  it('sends to the rule host and port and keeps the input path for every generated input it accepts', () => {
    const random = randomSource(0x5eed0068);
    let accepted = 0;
    let refused = 0;
    for (let round = 0; round < 3000; round += 1) {
      const rule = random.pick(propertyHosts);
      const port = random.chance(0.5) ? hostRulePort(rule) : random.chance(0.2) ? random.int(1, 65_535) : undefined;
      const path = generatedPath(random);
      const query = Array.from({ length: random.int(0, 3) }, () => [random.pick(['q', 'page', 'a b', '/x', '#', '?', '&']), random.pick(['', '1', 'a&b=c', '#frag', '../..', '%2e'])]);
      const placement = random.pick<Secret['placement']>([
        { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        { kind: 'query', name: 'key' },
      ]);
      const result = prepareRequest(
        { ...base, host: rule.host, ...(port === undefined ? {} : { port }), path, query },
        bindingWith({ hosts: propertyHosts, placement }),
        limits,
      );
      if (!result.ok) {
        refused += 1;
        expect(['path_invalid', 'host_not_allowed', 'input_invalid']).toContain(reasonSchema.parse(result.error.details).reason);
        continue;
      }
      accepted += 1;
      const sent = new URL(result.value.url);
      const matched = propertyHosts.find((candidate) => candidate.host === sent.hostname && hostRulePort(candidate) === result.value.request.port);
      expect(matched).toBeDefined();
      expect(sent.hostname).toBe(rule.host);
      const defaultRule = propertyHosts.find((candidate) => candidate.host === rule.host && hostRulePort(candidate) === (candidate.scheme === 'http' ? 80 : 443));
      expect(result.value.request.port).toBe(port ?? (defaultRule === undefined ? Number.NaN : hostRulePort(defaultRule)));
      expect(sent.hostname).toBe(result.value.request.host);
      expect(Number(sent.port || (sent.protocol === 'http:' ? 80 : 443))).toBe(result.value.request.port);
      expect(sent.protocol).toBe(`${result.value.request.scheme}:`);
      expect(sent.pathname).toBe(path);
      expect(result.value.request.path).toBe(path);
      expect(sent.hash).toBe('');
    }
    expect(accepted).toBeGreaterThan(1000);
    expect(refused).toBeGreaterThan(300);
  });
});
