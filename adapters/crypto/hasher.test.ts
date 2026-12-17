import { describe, expect, it } from 'vitest';

import { canonicalize, type JsonValue } from '#core/domain/index.js';

import { sha256Hasher } from './hasher.js';

const prng = (seed: number): (() => number) => {
  let state = seed;
  return () => {
    state = (state * 1664525 + 1013904223) % 4294967296;
    return state / 4294967296;
  };
};

const pick = (rng: () => number, size: number): number => Math.floor(rng() * size);

const scalar = (rng: () => number): JsonValue => {
  const values: readonly JsonValue[] = [null, true, false, 'alpha', 'beta', pick(rng, 1000) - 500, rng() / 1000];
  const value = values[pick(rng, values.length)];
  if (value === undefined) throw new Error('generator selected no scalar');
  return value;
};

const jsonValue = (rng: () => number, depth: number): JsonValue => {
  if (depth <= 0) return scalar(rng);
  const kind = pick(rng, 4);
  if (kind === 0) return scalar(rng);
  if (kind === 1) {
    const values: JsonValue[] = [];
    const length = pick(rng, 4);
    for (let index = 0; index < length; index += 1) values.push(jsonValue(rng, depth - 1));
    return values;
  }
  const output: Record<string, JsonValue> = {};
  const length = 1 + pick(rng, 5);
  for (let index = 0; index < length; index += 1) {
    output[`key_${pick(rng, 20)}_${index}`] = jsonValue(rng, depth - 1);
  }
  return output;
};

const isJsonObject = (value: JsonValue): value is { readonly [key: string]: JsonValue } =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

const reorderObjects = (value: JsonValue): JsonValue => {
  if (Array.isArray(value)) return value.map(reorderObjects);
  if (isJsonObject(value)) {
    const output: Record<string, JsonValue> = {};
    for (const key of Object.keys(value).reverse()) {
      const child = value[key];
      if (child === undefined) throw new Error('object key disappeared');
      output[key] = reorderObjects(child);
    }
    return output;
  }
  return value;
};

describe('sha256Hasher', () => {
  it('hashes utf-8 input as sha-256 hex', () => {
    expect(sha256Hasher.sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('produces equal hashes for structurally equal canonical payloads', () => {
    const rng = prng(8);
    for (let index = 0; index < 500; index += 1) {
      const payload = jsonValue(rng, 4);
      expect(sha256Hasher.sha256Hex(canonicalize(reorderObjects(payload)))).toBe(
        sha256Hasher.sha256Hex(canonicalize(payload)),
      );
    }
  });

  it('changes when one byte changes', () => {
    expect(sha256Hasher.sha256Hex('payload')).not.toBe(sha256Hasher.sha256Hex('payloae'));
  });
});
