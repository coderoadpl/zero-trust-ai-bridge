import { describe, expect, it } from 'vitest';

import { DENIED_SCOPES, minimalCoveringScopes, scopesSatisfied } from './scopes.js';

const coverage = {
  'provider.write': ['provider.read', 'provider.labels'],
  'provider.compose': ['provider.send'],
  'provider.everything': ['provider.read', 'provider.write', 'provider.send'],
};

describe('minimalCoveringScopes', () => {
  it('drops a scope another requested scope already authorises', () => {
    expect(minimalCoveringScopes(['provider.read', 'provider.write', 'provider.send'], coverage)).toEqual({
      ok: true,
      value: ['provider.send', 'provider.write'],
    });
  });

  it('keeps a scope nothing else covers', () => {
    expect(minimalCoveringScopes(['provider.send'], coverage)).toEqual({ ok: true, value: ['provider.send'] });
  });

  it('deduplicates repeated requirements', () => {
    expect(minimalCoveringScopes(['provider.read', 'provider.read'], coverage)).toEqual({
      ok: true,
      value: ['provider.read'],
    });
  });

  it('returns an empty set for an empty registry', () => {
    expect(minimalCoveringScopes([], coverage)).toEqual({ ok: true, value: [] });
  });

  it('keeps exactly one of two mutually covering scopes', () => {
    const mutual = { alpha: ['beta'], beta: ['alpha'] };
    expect(minimalCoveringScopes(['beta', 'alpha'], mutual)).toEqual({ ok: true, value: ['alpha'] });
  });

  it('refuses the permanently denied mailbox scope even when a descriptor asks for it', () => {
    expect(minimalCoveringScopes(['provider.read', 'https://mail.google.com/'], coverage)).toMatchObject({
      ok: false,
      error: { code: 'validation', details: { scopes: ['https://mail.google.com/'] } },
    });
  });

  it('never lets a covering scope smuggle the denied scope back in', () => {
    expect(DENIED_SCOPES.has('https://mail.google.com/')).toBe(true);
    const value = minimalCoveringScopes(['provider.read', 'provider.write'], {
      'provider.write': ['provider.read', 'https://mail.google.com/'],
    });
    expect(value).toEqual({ ok: true, value: ['provider.write'] });
  });
});

describe('scopesSatisfied', () => {
  it('accepts a requirement a broader granted scope already authorises', () => {
    expect(scopesSatisfied(['provider.write'], ['provider.read'], coverage)).toBe(true);
  });

  it('accepts an exact match without any coverage table', () => {
    expect(scopesSatisfied(['provider.read'], ['provider.read'], {})).toBe(true);
  });

  it('refuses a requirement nothing granted covers', () => {
    expect(scopesSatisfied(['provider.write'], ['provider.send'], coverage)).toBe(false);
  });

  it('refuses when only some requirements are covered', () => {
    expect(scopesSatisfied(['provider.write'], ['provider.read', 'provider.send'], coverage)).toBe(false);
  });
});
