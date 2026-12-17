import { describe, expect, it } from 'vitest';

import { canonicalize, type JsonValue } from './canonical-json.js';

const isJsonValue = (value: unknown): value is JsonValue => {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJsonValue);
  if (typeof value !== 'object') return false;
  return Object.values(value).every(isJsonValue);
};

const parseJsonValue = (text: string): JsonValue => {
  const value: unknown = JSON.parse(text);
  if (!isJsonValue(value)) throw new TypeError('expected JSON value');
  return value;
};

describe('canonicalize', () => {
  it('sorts object keys and ignores source whitespace', () => {
    expect(canonicalize({ b: 1, a: { d: false, c: null } })).toBe('{"a":{"c":null,"d":false},"b":1}');
    expect(canonicalize(parseJsonValue('{ "a" : { "c" : null, "d" : false }, "b" : 1 }'))).toBe(
      '{"a":{"c":null,"d":false},"b":1}',
    );
  });

  it('preserves array order', () => {
    expect(canonicalize(['a', 'b'])).not.toBe(canonicalize(['b', 'a']));
  });

  it('serializes numbers like JSON.stringify', () => {
    expect(canonicalize({ exponent: 100000000000000000000, negativeZero: -0 })).toBe(
      '{"exponent":100000000000000000000,"negativeZero":0}',
    );
  });

  it('rejects values that JSON cannot carry deterministically', () => {
    for (const value of [Number.NaN, Infinity, -Infinity, undefined] as const) {
      // @ts-expect-error runtime hardening accepts hostile JavaScript callers
      expect(() => canonicalize(value)).toThrow(TypeError);
    }
    // @ts-expect-error runtime hardening accepts hostile JavaScript callers
    expect(() => canonicalize({ ok: true, missing: undefined })).toThrow(TypeError);
    // @ts-expect-error runtime hardening accepts hostile JavaScript callers
    expect(() => canonicalize([true, undefined])).toThrow(TypeError);
  });
});
