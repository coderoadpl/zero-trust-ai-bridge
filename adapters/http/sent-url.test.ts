import { describe, expect, it } from 'vitest';

import type { SecretHostRule } from '#core/domain/index.js';

import { sentUrlMatches } from './sent-url.js';

const rule: SecretHostRule = { host: 'api.example.com', scheme: 'https' };
const portRule: SecretHostRule = { host: 'api.example.com', port: 8443, scheme: 'https' };

describe('sentUrlMatches', () => {
  it.each([
    ['a dot segment', 'https://api.example.com/a/./b', rule, 443, '/a/./b'],
    ['a dot-dot segment', 'https://api.example.com/a/../b', rule, 443, '/a/../b'],
    ['an encoded dot-dot segment', 'https://api.example.com/a/%2e%2e/b', rule, 443, '/a/%2e%2e/b'],
    ['a scheme-relative reference that moved the host', new URL('//evil/x', 'https://api.example.com').href, rule, 443, '//evil/x'],
    ['a backslash', 'https://api.example.com/a\\b', rule, 443, '/a\\b'],
    ['another host', 'https://evil.example.com/a', rule, 443, '/a'],
    ['another port', 'https://api.example.com:444/a', rule, 443, '/a'],
    ['the default port under a non-default port rule', 'https://api.example.com/a', portRule, 8443, '/a'],
    ['another scheme', 'http://api.example.com:443/a', rule, 443, '/a'],
  ] as const)('refuses %s', (_name, text, hostRule, port, path) => {
    expect(sentUrlMatches(URL.parse(text), hostRule, port, path)).toBe(false);
  });

  it('refuses a URL that did not parse', () => {
    expect(sentUrlMatches(null, rule, 443, '/a')).toBe(false);
  });

  it.each([
    ['the default port', 'https://api.example.com/a/b?x=1', rule, 443, '/a/b'],
    ['a non-default port rule', 'https://api.example.com:8443/a', portRule, 8443, '/a'],
    ['an empty inner segment', 'https://api.example.com/a//b', rule, 443, '/a//b'],
  ] as const)('accepts %s', (_name, text, hostRule, port, path) => {
    expect(sentUrlMatches(URL.parse(text), hostRule, port, path)).toBe(true);
  });
});
