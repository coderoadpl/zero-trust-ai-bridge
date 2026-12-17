import { Readable } from 'node:stream';

import { afterEach, describe, expect, it } from 'vitest';

import type { SecretPublic } from '#core/contract/index.js';

import {
  hostRulesFrom,
  parseGrace,
  parsePlacement,
  parseSecretRef,
  readSecretValue,
  secretDetailRows,
  secretSummary,
  withoutHeaders,
  withoutHosts,
} from './secret-input.js';

const now = '2026-11-13T08:00:00.000Z';

const secret: SecretPublic = {
  id: '00000000-0000-4000-8000-000000000041',
  pool: 'dev',
  name: 'github-agent',
  description: '',
  placement: { kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'ApiKey ' },
  hosts: [{ host: 'api.github.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [],
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: now,
};

const originalStdin = process.stdin;

afterEach(() => {
  Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
});

describe('secret CLI input parsing', () => {
  it.each([
    ['header:Authorization:bearer', { kind: 'header', name: 'Authorization', scheme: 'bearer' }],
    ['header:X-Key:prefix=Key: ', { kind: 'header', name: 'X-Key', scheme: 'prefix', prefix: 'Key: ' }],
    ['query:api_key', { kind: 'query', name: 'api_key' }],
    ['basic', { kind: 'basic' }],
    ['json:auth.token', { kind: 'json_body', path: ['auth', 'token'] }],
    ['cookie:sid', { kind: 'cookie', name: 'sid' }],
  ])('parses the placement %s', (spec, expected) => {
    expect(parsePlacement(spec)).toEqual({ ok: true, value: expected });
  });

  it.each(['', ':x', 'nothing', 'header:X', 'header::bearer', 'header:X:weird', 'query:', 'cookie:', 'json:', 'path:x'])(
    'refuses the placement %j',
    (spec) => {
      expect(parsePlacement(spec)).toMatchObject({ ok: false, error: { details: { reason: 'placement_invalid' } } });
    },
  );

  it('parses grace durations with and without a unit', () => {
    expect(['0', '45', '90s', '30m', '1h', '2d'].map((spec) => parseGrace(spec))).toEqual(
      [0, 45, 90, 1800, 3600, 172_800].map((value) => ({ ok: true, value })),
    );
    expect(parseGrace('1.5h')).toMatchObject({ ok: false });
  });

  it('splits a secret reference into pool and name', () => {
    expect(parseSecretRef('dev/github-agent')).toEqual({ ok: true, value: { pool: 'dev', name: 'github-agent' } });
    expect(parseSecretRef('a/b/c')).toMatchObject({ ok: false });
  });

  it('removes hosts by name or by effective port and headers case-insensitively', () => {
    const rules = hostRulesFrom(['plain.example.com', 'tls.example.com', 'tls.example.com:8443'], ['plain.example.com']);
    expect(rules).toEqual({
      ok: true,
      value: [
        { host: 'plain.example.com', scheme: 'http' },
        { host: 'tls.example.com', scheme: 'https' },
        { host: 'tls.example.com', port: 8443, scheme: 'https' },
      ],
    });
    if (!rules.ok) return;
    expect(withoutHosts(rules.value, ['plain.example.com:80', 'tls.example.com:443'])).toEqual({
      ok: true,
      value: [{ host: 'tls.example.com', port: 8443, scheme: 'https' }],
    });
    expect(withoutHosts(rules.value, ['plain.example.com:443'])).toMatchObject({ ok: false, error: { details: { reason: 'host_not_listed' } } });
    expect(withoutHeaders(['X-One', 'X-Two'], ['x-one'])).toEqual(['X-Two']);
  });

  it('reports a stdin read failure without any content', async () => {
    const failing = new Readable({
      read() {
        this.destroy(Object.assign(new Error('broken pipe'), { code: 'EPIPE' }));
      },
    });
    Object.defineProperty(process, 'stdin', { configurable: true, value: failing });
    await expect(readSecretValue('-', { kind: 'query' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'EPIPE' } },
    });
    const thrown = new Readable({
      read() {
        this.destroy(new Error('no code'));
      },
    });
    Object.defineProperty(process, 'stdin', { configurable: true, value: thrown });
    await expect(readSecretValue('-', { kind: 'query' }, null)).resolves.toMatchObject({ ok: false, error: { details: { reason: 'unknown' } } });
  });

  it('summarises every placement kind and the revoked state without values', () => {
    expect(secretSummary(secret)).toBe('dev/github-agent  v1 batch header:X-Api-Key:prefix=ApiKey  https://api.github.com  revoked');
    expect(secretSummary({ ...secret, placement: { kind: 'json_body', path: ['auth', 'key'] }, revokedAt: null })).toBe(
      'dev/github-agent  v1 batch json:auth.key https://api.github.com',
    );
    expect(secretSummary({ ...secret, placement: { kind: 'cookie', name: 'sid' }, revokedAt: null })).toContain(' cookie:sid ');
    const rows = Object.fromEntries(secretDetailRows(secret));
    expect(rows).toMatchObject({ extraRequestHeaders: '—', status: `revoked ${now}`, placement: 'header:X-Api-Key:prefix=ApiKey ' });
  });
});
