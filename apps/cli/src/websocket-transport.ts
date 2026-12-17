import { randomBytes, timingSafeEqual } from 'node:crypto';
import Ws, { WebSocketServer, type RawData } from 'ws';

import { looseEnvelopeSchema, parseHomeAssistantJson } from '#core/contract/index.js';
import { err, ok, providerError, type AppError, type Result } from '#core/domain/index.js';

const cliFrameLimit = 1_048_576;
const controlPingIntervalMs = 250;

const readFrame = (data: RawData): string =>
  (Array.isArray(data) ? Buffer.concat(data) : Buffer.isBuffer(data) ? data : Buffer.from(data)).toString('utf8');

export const frameJson = (data: RawData): unknown => parseHomeAssistantJson(readFrame(data));

export const connectBridge = (input: { url: string; headers: Record<string, string> }): Promise<Result<Ws, AppError>> => new Promise((resolve) => {
  const ws = new Ws(input.url, { headers: input.headers, handshakeTimeout: 25_000, maxPayload: cliFrameLimit, maxFragments: 1024, perMessageDeflate: false, followRedirects: false, rejectUnauthorized: true });
  ws.on('error', () => { resolve(err(providerError('Could not open the bridge WebSocket'))); });
  ws.once('open', () => {
    ws.pause();
    resolve(ok(ws));
  });
  ws.once('unexpected-response', (_request, response) => {
    let body = '';
    response.setEncoding('utf8');
    response.on('data', (chunk: unknown) => {
      if (typeof chunk !== 'string' || Buffer.byteLength(body) + Buffer.byteLength(chunk) > 65_536) {
        resolve(err(providerError('Invalid WebSocket refusal from the bridge')));
        response.destroy();
        ws.terminate();
      } else {
        body += chunk;
      }
    });
    response.once('error', () => {
      resolve(err(providerError('Could not read the bridge refusal')));
      ws.terminate();
    });
    response.once('end', () => {
      let result: unknown;
      try {
        result = JSON.parse(body);
      } catch {
        result = null;
      }
      const denied = looseEnvelopeSchema.safeParse(result);
      resolve(err(denied.success && !denied.data.ok ? denied.data.error : providerError(`The WebSocket upgrade returned HTTP ${String(response.statusCode)}`)));
      ws.terminate();
    });
    response.setTimeout(5000, () => response.destroy(new Error('Bridge refusal timed out')));
  });
});

export const openLocalListener = (host: string, port: number, allowedOrigin?: string): Promise<Result<{ server: WebSocketServer; path: string }, AppError>> => new Promise((resolve) => {
  const path = `/${randomBytes(32).toString('base64url')}/api/websocket`;
  const expected = Buffer.from(path);
  const verifyClient: Ws.VerifyClientCallbackSync = ({ req }) => {
    const origin = req.headers.origin;
    if ((origin !== undefined && origin !== allowedOrigin) || server.clients.size !== 0 || req.url === undefined) return false;
    const requested = Buffer.from(req.url);
    return requested.length === expected.length && timingSafeEqual(requested, expected);
  };
  const server = new WebSocketServer({
    host, port, maxPayload: cliFrameLimit, maxFragments: 1024, perMessageDeflate: false,
    verifyClient,
  });
  server.on('error', () => { resolve(err(providerError('Could not start the local WebSocket listener'))); });
  server.once('listening', () => { resolve(ok({ server, path })); });
});

export const linkSockets = (first: Ws, second: Ws): void => {
  for (const [source, target] of [[first, second], [second, first]] as const) {
    source.on('message', (data, binary) => {
      if (target.readyState !== Ws.OPEN) return;
      if (binary) {
        source.close(1003, 'binary_frame');
        target.close(1003, 'binary_frame');
        return;
      }
      const text = readFrame(data);
      if (target.bufferedAmount + Buffer.byteLength(text) > cliFrameLimit) {
        source.close(1009, 'buffer_limit');
        target.close(1009, 'buffer_limit');
        return;
      }
      target.send(text, (cause) => {
        if (cause != null) source.terminate();
      });
    });
    source.on('close', (code) => {
      if (target.readyState === Ws.OPEN) target.close([1000, 1001, 1003, 1008, 1009, 1011, 1013].includes(code) ? code : 1011);
    });
    source.on('error', () => { target.terminate(); });
  }
  let lastPing = -Infinity;
  const activity = (): void => {
    const now = performance.now();
    if (second.readyState !== Ws.OPEN || now - lastPing < controlPingIntervalMs) return;
    lastPing = now;
    second.ping(undefined, undefined, (cause?: Error | null) => { if (cause != null) first.terminate(); });
  };
  first.on('ping', activity);
  first.on('pong', activity);
  first.resume();
  second.resume();
};
