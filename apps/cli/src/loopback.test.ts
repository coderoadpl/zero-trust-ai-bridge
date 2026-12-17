import { createServer } from 'node:net';

import { describe, expect, it } from 'vitest';

import type { AppError, Result } from '#core/domain/index.js';

import { awaitOAuthCallback, type LoopbackCallback } from './loopback.js';

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      probe.close(() => {
        resolve(port);
      });
    });
  });

interface Listener {
  port: number;
  callback: Promise<Result<LoopbackCallback, AppError>>;
}

const listen = async (): Promise<Listener> => {
  const port = await freePort();
  let markReady: () => void = () => {};
  const ready = new Promise<void>((resolve) => {
    markReady = resolve;
  });
  const callback = awaitOAuthCallback({ port, onListening: markReady });
  await ready;
  return { port, callback };
};

describe('awaitOAuthCallback', () => {
  it('accepts the consent redirect and tells the owner to close the window', async () => {
    const listener = await listen();

    const response = await fetch(`http://127.0.0.1:${String(listener.port)}/callback?code=auth-code&state=nonce`);

    expect(response.status).toBe(200);
    expect(await response.text()).toContain('You can close this window');
    await expect(listener.callback).resolves.toEqual({ ok: true, value: { code: 'auth-code', state: 'nonce' } });
  });

  it('reports a denied consent screen', async () => {
    const listener = await listen();

    const response = await fetch(`http://127.0.0.1:${String(listener.port)}/callback?error=access_denied`);

    expect(response.status).toBe(400);
    await expect(listener.callback).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Google refused the consent request: access_denied' },
    });
  });

  it('sanitises an unexpected error parameter', async () => {
    const listener = await listen();

    await fetch(`http://127.0.0.1:${String(listener.port)}/callback?error=%3Cscript%3E`);

    await expect(listener.callback).resolves.toMatchObject({
      ok: false,
      error: { message: 'Google refused the consent request: unknown_error' },
    });
  });

  it('refuses a redirect without an authorization code', async () => {
    const listener = await listen();

    await fetch(`http://127.0.0.1:${String(listener.port)}/callback?state=nonce`);

    await expect(listener.callback).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('ignores every path but the callback', async () => {
    const listener = await listen();

    const ignored = await fetch(`http://127.0.0.1:${String(listener.port)}/favicon.ico`);
    expect(ignored.status).toBe(404);

    await fetch(`http://127.0.0.1:${String(listener.port)}/callback?code=auth-code&state=nonce`);
    await expect(listener.callback).resolves.toMatchObject({ ok: true });
  });

  it('gives up when the browser never comes back', async () => {
    const port = await freePort();

    await expect(awaitOAuthCallback({ port, timeoutMs: 20 })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });

  it('reports a port it cannot bind', async () => {
    const port = await freePort();
    const blocker = createServer();
    await new Promise<void>((resolve) => {
      blocker.listen(port, '127.0.0.1', resolve);
    });

    try {
      await expect(awaitOAuthCallback({ port, timeoutMs: 5_000 })).resolves.toMatchObject({
        ok: false,
        error: { code: 'internal', message: `Could not listen on 127.0.0.1:${String(port)}` },
      });
    } finally {
      await new Promise<void>((resolve) => {
        blocker.close(() => {
          resolve();
        });
      });
    }
  });
});
