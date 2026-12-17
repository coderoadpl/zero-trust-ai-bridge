import { describe, expect, it } from 'vitest';

import { err, ok, type Result } from './result.js';

describe('Result', () => {
  it('wraps a value as a success', () => {
    expect(ok(42)).toEqual({ ok: true, value: 42 });
  });

  it('wraps an error as a failure', () => {
    expect(err('boom')).toEqual({ ok: false, error: 'boom' });
  });

  it('narrows on the ok discriminant', () => {
    const results: Result<number, string>[] = [ok(1), err('boom')];
    expect(results.map((result) => (result.ok ? result.value : result.error))).toEqual([1, 'boom']);
  });
});
