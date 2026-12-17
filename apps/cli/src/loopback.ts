import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

import { CONNECT_REDIRECT_PATH } from '#core/contract/index.js';
import { err, internal, ok, validation, type AppError, type Result } from '#core/domain/index.js';

export interface LoopbackCallback {
  code: string;
  state: string;
}

export interface LoopbackOptions {
  port: number;
  timeoutMs?: number;
  onListening?: () => void;
}

const page = (message: string): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>zero-trust-ai-bridge</title></head><body><p>${message}</p></body></html>`;

const reply = (response: ServerResponse, status: number, message: string): void => {
  response.writeHead(status, { 'content-type': 'text/html; charset=utf-8' });
  response.end(page(message));
};

const callbackFrom = (url: URL): Result<LoopbackCallback, AppError> => {
  const denial = url.searchParams.get('error');
  if (denial !== null) {
    const reason = /^[a-z_]+$/u.test(denial) ? denial : 'unknown_error';
    return err(validation(`Google refused the consent request: ${reason}`));
  }
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (code === null || state === null) return err(validation('Consent redirect carried no authorization code'));
  return ok({ code, state });
};

export const awaitOAuthCallback = (options: LoopbackOptions): Promise<Result<LoopbackCallback, AppError>> =>
  new Promise((resolve) => {
    const timeoutMs = options.timeoutMs ?? 300_000;
    let settled = false;
    const finish = (result: Result<LoopbackCallback, AppError>): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.close();
      server.closeAllConnections();
      resolve(result);
    };
    const handle = (request: IncomingMessage, response: ServerResponse): void => {
      const url = new URL(request.url ?? '/', `http://127.0.0.1:${String(options.port)}`);
      if (url.pathname !== CONNECT_REDIRECT_PATH) {
        reply(response, 404, 'Not found.');
        return;
      }
      const callback = callbackFrom(url);
      reply(
        response,
        callback.ok ? 200 : 400,
        callback.ok ? 'Consent received. You can close this window.' : 'Consent failed. Return to the terminal.',
      );
      finish(callback);
    };
    const server = createServer((request, response) => {
      handle(request, response);
    });
    server.on('error', () => {
      finish(err(internal(`Could not listen on 127.0.0.1:${String(options.port)}`)));
    });
    const timer = setTimeout(() => {
      finish(err(internal('Timed out waiting for the Google consent redirect')));
    }, timeoutMs);
    server.listen(options.port, '127.0.0.1', () => {
      options.onListening?.();
    });
  });
