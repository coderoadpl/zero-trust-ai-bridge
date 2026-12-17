import { describe, expect, it } from 'vitest';

import type { SecretPublic } from '#core/contract/index.js';
import { SecretPlacementSchema, type SecretPlacement } from '#core/domain/index.js';

import {
  defaultPlacementDraft,
  graceSecondsFrom,
  headerNamesFromText,
  hostRuleLabel,
  hostRulesFromText,
  hostRulesText,
  openRollbackDeadline,
  placementDraftFrom,
  placementFromDraft,
  placementLabel,
  sentAs,
  positiveInteger,
  secretValueFor,
} from './secret-form.js';

const placements: readonly [SecretPlacement, string][] = [
  [{ kind: 'header', name: 'Authorization', scheme: 'bearer' }, 'header:Authorization:bearer'],
  [{ kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, 'header:X-Api-Key:raw'],
  [{ kind: 'header', name: 'Authorization', scheme: 'prefix', prefix: 'Key ' }, 'header:Authorization:prefix=Key '],
  [{ kind: 'query', name: 'api_key' }, 'query:api_key'],
  [{ kind: 'basic' }, 'basic'],
  [{ kind: 'json_body', path: ['auth', 'token'] }, 'json:auth.token'],
  [{ kind: 'cookie', name: 'session' }, 'cookie:session'],
];

const secret = (versions: SecretPublic['versions'], overrides: Partial<SecretPublic> = {}): SecretPublic => ({
  id: '00000000-0000-4000-8000-000000000041',
  pool: 'personal-apis',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: versions.length,
  versions,
  createdAt: '2026-11-13T08:00:00.000Z',
  updatedAt: '2026-11-13T08:00:00.000Z',
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
});

const version = (number: number, usableUntil: string | null, destroyedAt: string | null = null): SecretPublic['versions'][number] => ({
  version: number,
  valueLength: 32,
  createdAt: '2026-11-13T08:00:00.000Z',
  supersededAt: usableUntil,
  usableUntil,
  destroyedAt,
});

describe('secret form helpers', () => {
  it('round-trips every placement kind through the draft and labels it in the CLI grammar', () => {
    for (const [placement, label] of placements) {
      expect(placementFromDraft(placementDraftFrom(placement))).toEqual({ ok: true, value: placement });
      expect(placementLabel(placement)).toBe(label);
    }
    expect(placementFromDraft({ ...defaultPlacementDraft, name: 'Host' })).toEqual({
      ok: false,
      message: 'Placement header is not valid: check the name, prefix or path.',
      field: 'placement',
    });
    expect(placementFromDraft({ ...defaultPlacementDraft, kind: 'json_body', path: 'a..b' }).ok).toBe(false);
  });

  it('says in words how each placement sends the value', () => {
    expect(
      [
        { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        { kind: 'header', name: 'X-Key', scheme: 'raw' },
        { kind: 'header', name: 'Authorization', scheme: 'prefix', prefix: 'Key ' },
        { kind: 'query', name: 'api_key' },
        { kind: 'basic' },
        { kind: 'json_body', path: ['auth', 'token'] },
        { kind: 'cookie', name: 'sid' },
      ].map((placement) => sentAs(SecretPlacementSchema.parse(placement))),
    ).toEqual([
      'Authorization: Bearer …',
      'X-Key: …',
      'Authorization: Key …',
      'URL query api_key=…',
      'Basic authentication (username and password)',
      'JSON body field auth.token',
      'Cookie sid=…',
    ]);
  });

  it('reads host lines with an optional scheme and port, lowercases them and refuses anything else', () => {
    expect(hostRulesFromText('API.example.com\napi.example.com:8443, http://legacy.example.com\n\nhttps://x.example.org:443')).toEqual({
      ok: true,
      value: [
        { host: 'api.example.com', scheme: 'https' },
        { host: 'api.example.com', scheme: 'https', port: 8443 },
        { host: 'legacy.example.com', scheme: 'http' },
        { host: 'x.example.org', scheme: 'https', port: 443 },
      ],
    });
    expect(hostRulesFromText('  ')).toEqual({ ok: false, message: 'Add at least one host.', field: 'hosts' });
    expect(hostRulesFromText('not a host!')).toEqual({
      ok: false,
      message: '"not a host!" is not a host name. Example: api.example.com',
      field: 'hosts',
    });
    for (const bad of ['ftp://api.example.com', 'localhost', '10.0.0.1', 'api.example.com/path', 'api.example.com:0', 'a b.example.com']) {
      expect(hostRulesFromText(bad).ok).toBe(false);
    }
    expect(hostRulesText([{ host: 'api.example.com', scheme: 'https' }, { host: 'legacy.example.com', scheme: 'http', port: 8080 }])).toBe(
      'https://api.example.com\nhttp://legacy.example.com:8080',
    );
    expect(hostRuleLabel({ host: 'api.example.com', scheme: 'https', port: 443 })).toBe('https://api.example.com:443');
  });

  it('parses header names, positive integers and grace seconds', () => {
    expect(headerNamesFromText(' X-One, X-Two\n\n')).toEqual(['X-One', 'X-Two']);
    expect(positiveInteger(' 12 ', 'Calls')).toEqual({ ok: true, value: 12 });
    expect(positiveInteger('0', 'Calls')).toEqual({ ok: false, message: 'Calls must be a positive whole number.' });
    expect(positiveInteger('1.5', 'Calls').ok).toBe(false);
    expect(graceSecondsFrom('')).toEqual({ ok: true, value: undefined });
    expect(graceSecondsFrom('0')).toEqual({ ok: true, value: 0 });
    expect(graceSecondsFrom('-1')).toEqual({ ok: false, message: 'Enter a whole number of seconds, e.g. 3600 for one hour.', field: 'grace' });
  });

  it('builds a token or basic value and refuses an empty one', () => {
    const bearer: SecretPlacement = { kind: 'header', name: 'Authorization', scheme: 'bearer' };
    expect(secretValueFor(bearer, { token: 'tok', username: '', password: '' })).toEqual({ ok: true, value: 'tok' });
    expect(secretValueFor(bearer, { token: '', username: 'u', password: 'p' })).toEqual({ ok: false, message: 'Enter the secret value.', field: 'value' });
    expect(secretValueFor({ kind: 'basic' }, { token: '', username: 'u', password: 'p' })).toEqual({ ok: true, value: { username: 'u', password: 'p' } });
    expect(secretValueFor({ kind: 'basic' }, { token: 'tok', username: 'u', password: '' }).ok).toBe(false);
    expect(secretValueFor({ kind: 'basic' }, { token: 'tok', username: '', password: 'p' }).ok).toBe(false);
  });

  it('opens rollback only while the previous version is undestroyed and inside its window', () => {
    const now = Date.parse('2026-11-13T09:00:00.000Z');
    const open = '2026-11-13T10:00:00.000Z';
    expect(openRollbackDeadline(secret([version(1, open), version(2, null)]), now)).toBe(open);
    expect(openRollbackDeadline(secret([version(1, '2026-11-13T08:30:00.000Z'), version(2, null)]), now)).toBeNull();
    expect(openRollbackDeadline(secret([version(1, open, '2026-11-13T08:40:00.000Z'), version(2, null)]), now)).toBeNull();
    expect(openRollbackDeadline(secret([version(1, null), version(2, null)]), now)).toBeNull();
    expect(openRollbackDeadline(secret([version(1, null)]), now)).toBeNull();
    expect(openRollbackDeadline(secret([version(1, open), version(2, null)], { revokedAt: '2026-11-13T08:50:00.000Z' }), now)).toBeNull();
  });
});
