import { describe, expect, it, vi } from 'vitest';

import { readV7ObjectBody, v7ObjectLimits } from '../contract/v7-relay.ts';

import { transferV7Object } from './v7-relay.ts';

const input = { origin: 'https://v7.invalid', token: 'A'.repeat(43), id: 'B'.repeat(42) + 'A' };
const reader = { method: 'GET' } as const;

describe('v7 independent ciphertext transport', () => {
  it('never sends alternative origins, non-IDs or unsealed input', async () => {
    const request = vi.fn<typeof fetch>();
    for (const origin of ['http://v7.invalid', 'https://old.invalid/ztab', 'https://a@v7.invalid', 'https://v7.invalid/']) {
      expect(await transferV7Object({ ...input, origin }, reader, request)).toMatchObject({ ok: false, error: { code: 'validation' } });
    }
    expect(await transferV7Object({ ...input, id: '../health' }, reader, request)).toMatchObject({ ok: false });
    expect(await transferV7Object(input, { method: 'PUT', wire: new Uint8Array([36]) }, request)).toMatchObject({ ok: false });
    expect(request).not.toHaveBeenCalled();
  });

  it('disables redirects and exposes only status-matched errors, not diagnostics', async () => {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ format: 7, error: 'unauthorized' }, { status: 401 }));
    expect(await transferV7Object(input, reader, request)).toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    expect(request.mock.calls[0]?.[0]).toBe(`${input.origin}/v7/objects/${input.id}`);
    expect(request.mock.calls[0]?.[1]).toMatchObject({ method: 'GET', redirect: 'error' });
    expect(new Headers(request.mock.calls[0]?.[1]?.headers).get('authorization')).toBe(`Bearer ${input.token}`);
    request.mockRejectedValueOnce(new Error('redirect diagnostic'));
    request.mockResolvedValueOnce(Response.json({ format: 7, error: 'unauthorized', extra: 'private' }, { status: 401 }));
    request.mockResolvedValueOnce(Response.json({ format: 7, error: 'unauthorized' }, { status: 403 }));
    request.mockResolvedValueOnce(new Response(new Uint8Array(v7ObjectLimits.objectBytes + 1), { status: 404 }));
    for (let attempt = 0; attempt < 4; attempt++) {
      expect(await transferV7Object(input, reader, request)).toMatchObject({ ok: false, error: { code: 'internal' } });
    }
  });
});

it('bounds a stalled request body without leaving its stream readable', async () => {
  const canceled = vi.fn();
  const stream = new ReadableStream<Uint8Array>({ cancel: canceled });
  const timeout = new AbortController();
  const result = readV7ObjectBody(stream, 1024, timeout.signal);
  timeout.abort();
  expect(await result).toBeUndefined();
  expect(canceled).toHaveBeenCalledOnce();
  expect(stream.locked).toBe(false);
});

it('cancels a request whose body deadline already passed', async () => {
  const canceled = vi.fn();
  const stream = new ReadableStream<Uint8Array>({ cancel: canceled });
  expect(await readV7ObjectBody(stream, 1024, AbortSignal.abort())).toBeUndefined();
  expect(canceled).toHaveBeenCalledOnce();
});
