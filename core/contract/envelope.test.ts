import { describe, expect, it } from 'vitest';

import { err, internal, ok } from '#core/domain/index.js';

import { looseEnvelopeSchema, toEnvelope } from './envelope.js';

describe('envelope', () => {
  it('maps a success result to an ok envelope', () => {
    expect(toEnvelope(ok({ status: 'ok' }))).toEqual({ ok: true, data: { status: 'ok' } });
  });

  it('maps a failure result to an error envelope', () => {
    expect(toEnvelope(err(internal('boom')))).toEqual({
      ok: false,
      error: { code: 'internal', message: 'boom' },
    });
  });

  it('parses both envelope shapes and rejects unknown error codes', () => {
    expect(looseEnvelopeSchema.safeParse({ ok: true, data: 1 }).success).toBe(true);
    expect(
      looseEnvelopeSchema.safeParse({ ok: false, error: { code: 'internal', message: 'x' } })
        .success,
    ).toBe(true);
    expect(
      looseEnvelopeSchema.safeParse({ ok: false, error: { code: 'nope', message: 'x' } }).success,
    ).toBe(false);
  });
});
