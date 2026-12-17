import { describe, expect, it } from 'vitest';

import { err, ok, providerError } from '#core/domain/index.js';

import { respond } from './respond.js';

describe('respond', () => {
  it('serves a success envelope as 200, never cached', async () => {
    const response = respond(ok({ status: 'ok' }));

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    await expect(response.json()).resolves.toEqual({ ok: true, data: { status: 'ok' } });
  });

  it('maps the error code to its HTTP status', () => {
    expect(respond(err(providerError())).status).toBe(502);
  });
});
