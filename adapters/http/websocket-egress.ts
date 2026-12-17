import { Server, STATUS_CODES, type IncomingMessage } from 'node:http';
import { Socket, type LookupFunction } from 'node:net';
import { rootCertificates } from 'node:tls';
import Ws, { WebSocketServer, type RawData } from 'ws';
import { z } from 'zod';

import {
  egressRefused,
  err,
  forbidden,
  homeAssistantAuthInvalidSchema,
  homeAssistantAuthOkSchema,
  homeAssistantAuthRequiredSchema,
  homeAssistantClientAuthSchema,
  homeAssistantClientFrameSchema,
  homeAssistantUpstreamFrameSchema,
  ok,
  parseHomeAssistantJson,
  providerError,
  staleTarget,
  type AppError,
  type Result,
  websocketRule,
} from '#core/domain/index.js';

import type { AddressPolicy } from './address-policy.js';
import { withDeadline, type EgressResolver, type SecretMaterialReader } from './egress-client.js';
import type { WebsocketPermit } from './operations/websocket.js';
import { createScrubber } from './scrub.js';

export interface WebsocketLimits {
  maxFrameBytes: number;
  handshakeMs: number;
  idleMs: number;
  lifetimeMs: number;
}

interface RelayOptions extends WebsocketLimits {
  material: SecretMaterialReader;
  resolver: EgressResolver;
  addressPolicy: AddressPolicy;
}

interface Traffic {
  frames: number;
  bytes: number;
  types: Record<string, number>;
}

export interface WebsocketEnd {
  code: number;
  reason: string;
  durationMs: number;
  client: Traffic;
  upstream: Traffic;
}

interface RelaySession {
  allows: readonly string[] | undefined;
  live: () => Promise<boolean>;
  ended: (end: WebsocketEnd) => void;
}

const emptyTraffic = () => ({ frames: 0, bytes: 0, types: new Map<string, number>() });
const snapshotTraffic = (traffic: ReturnType<typeof emptyTraffic>): Traffic => ({ ...traffic, types: Object.fromEntries(traffic.types) });
const closeHandshakeMs = 250;
const maxNamedTypes = 64;
const credentialIssuanceTypes = new Set(['auth/long_lived_access_token', 'auth/sign_path']);

const typeCounterSchema = z.enum([
  'auth_required', 'auth', 'auth_ok', 'get_states', 'get_config', 'get_services', 'subscribe_events',
  'subscribe_trigger', 'unsubscribe_events', 'call_service', 'render_template', 'ping', 'pong',
  'supported_features', 'result', 'event', 'config/device_registry/list', 'config/entity_registry/list',
  'config/area_registry/list', 'subscribe_entities', 'get_panels',
]);

const countType = (traffic: ReturnType<typeof emptyTraffic>, type: string, known: ReadonlySet<string>): void => {
  const named = traffic.types.size - Number(traffic.types.has('other'));
  const key = known.has(type) && (traffic.types.has(type) || named < maxNamedTypes) ? type : 'other';
  traffic.types.set(key, (traffic.types.get(key) ?? 0) + 1);
};

const rawText = (frame: RawData): string =>
  (Array.isArray(frame) ? Buffer.concat(frame) : Buffer.isBuffer(frame) ? frame : Buffer.from(frame)).toString('utf8');

const closeSocket = (ws: Ws, code: number, reason: string): void => {
  if (ws.readyState === Ws.CONNECTING) ws.terminate();
  if (ws.readyState === Ws.OPEN) ws.close(code, reason);
};

const canSend = (ws: Ws, text: string, maximum: number): boolean =>
  ws.readyState === Ws.OPEN && ws.bufferedAmount + Buffer.byteLength(text) <= maximum;

const startSession = (
  upstream: Ws,
  client: Ws,
  options: WebsocketLimits,
  session: RelaySession,
  hello: { required: string; ok: string },
  scrub: (text: string) => string | null,
): ((code: number, reason: string) => void) => {
  const started = Date.now();
  const fromClient = emptyTraffic();
  const fromUpstream = emptyTraffic();
  let authenticated = false;
  const knownTypes = new Set([...typeCounterSchema.options, ...session.allows?.filter((type) => type !== 'config/') ?? []]);
  let ending: Pick<WebsocketEnd, 'code' | 'reason' | 'durationMs'> | undefined;
  let settled = false;
  let closeDeadline: ReturnType<typeof setTimeout> | undefined;
  let checking = false;
  let checkDeadline: ReturnType<typeof setTimeout> | undefined;
  let idle: ReturnType<typeof setTimeout>;
  const settle = (): void => {
    if (settled || ending === undefined || client.readyState !== Ws.CLOSED || upstream.readyState !== Ws.CLOSED) return;
    settled = true;
    clearTimeout(closeDeadline);
    session.ended({ ...ending, client: snapshotTraffic(fromClient), upstream: snapshotTraffic(fromUpstream) });
  };
  const finish = (code: number, reason: string): void => {
    if (ending !== undefined) return;
    ending = { code, reason, durationMs: Date.now() - started };
    clearTimeout(idle);
    clearTimeout(handshake);
    clearTimeout(lifetime);
    clearInterval(principal);
    clearTimeout(checkDeadline);
    const wireCode = code === 1005 || code === 1006 ? 1011 : code;
    closeDeadline = setTimeout(() => {
      for (const peer of [client, upstream]) if (peer.readyState !== Ws.CLOSED) peer.terminate();
    }, closeHandshakeMs);
    closeSocket(client, wireCode, reason);
    closeSocket(upstream, wireCode, reason);
    settle();
  };
  const handshake = setTimeout(() => { finish(1008, 'client_handshake_timeout'); }, options.handshakeMs);
  const lifetime = setTimeout(() => { finish(1008, 'session_timeout'); }, options.lifetimeMs);
  const principal = setInterval(() => {
    if (checking) return;
    checking = true;
    checkDeadline = setTimeout(() => { finish(1011, 'authorization_unavailable'); }, 2000);
    void session.live().then((live) => {
      if (!live) finish(1008, 'authorization_ended');
    }).catch(() => { finish(1011, 'authorization_unavailable'); }).finally(() => {
      clearTimeout(checkDeadline);
      checking = false;
    });
  }, 1000);
  const activity = (): void => {
    if (ending !== undefined) return;
    clearTimeout(idle);
    idle = setTimeout(() => { finish(1008, 'idle_timeout'); }, options.idleMs);
  };
  const send = (target: Ws, text: string): void => {
    if (ending !== undefined) return;
    if (!canSend(target, text, options.maxFrameBytes)) { finish(1009, 'buffer_limit'); return; }
    target.send(text, (cause) => {
      if (cause != null) finish(1011, 'write_failed');
    });
  };
  const frame = (traffic: ReturnType<typeof emptyTraffic>, data: RawData, binary: boolean): string | null => {
    if (ending !== undefined) return null;
    if (binary) {
      finish(1003, 'binary_frame');
      return null;
    }
    const text = rawText(data);
    traffic.frames++;
    traffic.bytes += Buffer.byteLength(text);
    activity();
    return text;
  };
  for (const [peer, side] of [[upstream, 'upstream'], [client, 'client']] as const) {
    peer.on('ping', activity);
    peer.on('pong', activity);
    peer.once('close', (code) => { finish(code, `${side}_closed`); settle(); });
    peer.on('error', (cause) => {
      const limit = 'code' in cause && (cause.code === 'WS_ERR_UNSUPPORTED_MESSAGE_LENGTH' || cause.code === 'WS_ERR_TOO_MANY_BUFFERED_PARTS');
      finish(limit ? 1009 : 1011, limit ? 'frame_limit' : `${side}_socket_error`);
    });
  }
  upstream.on('message', (data, binary) => {
    const text = frame(fromUpstream, data, binary);
    if (text === null) return;
    if (!authenticated) { finish(1002, 'unexpected_upstream_frame'); return; }
    const safe = parseHomeAssistantJson(text) === undefined ? null : scrub(text);
    const parsed = homeAssistantUpstreamFrameSchema.safeParse(parseHomeAssistantJson(safe ?? ''));
    if (!parsed.success) { finish(1002, 'upstream_frame_rejected'); return; }
    for (const item of Array.isArray(parsed.data) ? parsed.data : [parsed.data]) countType(fromUpstream, item.type, knownTypes);
    send(client, JSON.stringify(parsed.data));
  });
  client.on('message', (data, binary) => {
    const text = frame(fromClient, data, binary);
    if (text === null) return;
    const json = parseHomeAssistantJson(text);
    if (!authenticated) {
      if (!homeAssistantClientAuthSchema.safeParse(json).success) { finish(1008, 'expected_client_auth'); return; }
      countType(fromClient, 'auth', knownTypes);
      authenticated = true;
      clearTimeout(handshake);
      send(client, hello.ok);
      return;
    }
    const parsed = homeAssistantClientFrameSchema.safeParse(json);
    if (!parsed.success) { finish(1008, 'invalid_client_frame'); return; }
    const items = Array.isArray(parsed.data) ? parsed.data : [parsed.data];
    if (items.some((item) => item.type === 'auth')) { finish(1008, 'unexpected_client_auth'); return; }
    for (const item of items) {
      countType(fromClient, item.type, knownTypes);
      if (credentialIssuanceTypes.has(item.type)) {
        send(client, JSON.stringify({ id: item.id ?? null, type: 'result', success: false, error: { code: 'ztab_forbidden', message: 'Message type issues credentials or signed access' } }));
      } else if (session.allows === undefined || session.allows.some((type) => type === item.type || (type === 'config/' && item.type.startsWith(type)))) {
        send(upstream, JSON.stringify(item));
      } else {
        send(client, JSON.stringify({ id: item.id ?? null, type: 'result', success: false, error: { code: 'ztab_forbidden', message: 'Message type is not granted' } }));
      }
    }
  });
  activity();
  send(client, hello.required);
  return finish;
};

interface UpstreamConnection {
  relay: (client: Ws, session: RelaySession) => (code: number, reason: string) => void;
  cancel: () => Promise<void>;
}

const authenticate = (
  upstream: Ws,
  value: string,
  signal: AbortSignal,
  scrub: (text: string) => string | null,
  options: WebsocketLimits,
): Promise<Result<UpstreamConnection, AppError>> => new Promise((resolve) => {
  let required: string | null = null;
  let handshakeDone = false;
  const refuse = (reason: string): void => {
    if (handshakeDone) return;
    handshakeDone = true;
    signal.removeEventListener('abort', onAbort);
    upstream.off('message', onMessage);
    const failed = (): void => { resolve(err(providerError('Home Assistant WebSocket handshake failed', { reason }))); };
    if (upstream.readyState === Ws.CLOSED) { failed(); return; }
    upstream.once('close', failed);
    upstream.terminate();
  };
  const onAbort = (): void => { refuse('handshake_timeout'); };
  const onClose = (): void => { refuse('handshake_closed'); };
  const onError = (): void => { refuse('upstream_connection_failed'); };
  upstream.on('error', onError);
  upstream.once('close', onClose);
  signal.addEventListener('abort', onAbort, { once: true });
  const onMessage = (data: RawData, binary: boolean): void => {
    if (binary) { refuse('binary_frame'); return; }
    const raw = rawText(data);
    const parsed = parseHomeAssistantJson(raw);
    const clean = parsed === undefined ? null : scrub(raw);
    if (required === null) {
      const hello = homeAssistantAuthRequiredSchema.safeParse(parseHomeAssistantJson(clean ?? ''));
      if (!hello.success) { refuse('expected_auth_required'); return; }
      required = JSON.stringify(hello.data);
      const auth = JSON.stringify({ type: 'auth', access_token: value });
      if (!canSend(upstream, auth, options.maxFrameBytes)) { refuse('frame_limit'); return; }
      upstream.send(auth, (cause) => {
        if (cause != null) refuse('upstream_write_failed');
      });
      return;
    }
    if (homeAssistantAuthInvalidSchema.safeParse(parsed).success) { refuse('auth_invalid'); return; }
    const hello = homeAssistantAuthOkSchema.safeParse(parseHomeAssistantJson(clean ?? ''));
    if (!hello.success) { refuse('expected_auth_ok'); return; }
    handshakeDone = true;
    const greeting = { required, ok: JSON.stringify(hello.data) };
    upstream.off('message', onMessage);
    upstream.pause();
    signal.removeEventListener('abort', onAbort);
    resolve(ok({
      cancel: () => new Promise<void>((closed) => {
        if (upstream.readyState === Ws.CLOSED) { closed(); return; }
        upstream.once('close', () => { closed(); });
        upstream.terminate();
      }),
      relay: (client, session) => {
        upstream.off('close', onClose);
        const finish = startSession(upstream, client, options, session, greeting, scrub);
        upstream.off('error', onError);
        if (upstream.readyState !== Ws.OPEN) finish(1011, 'upstream_closed');
        else upstream.resume();
        return finish;
      },
    }));
  };
  upstream.on('message', onMessage);
  if (signal.aborted) onAbort();
});

export const createWebsocketEgress = (options: RelayOptions) => async (target: WebsocketPermit, selection: NonNullable<Parameters<SecretMaterialReader['read']>[1]>, cancelled?: AbortSignal): Promise<Result<UpstreamConnection & { version: number }, AppError>> => {
  const controller = new AbortController();
  const timer = setTimeout(() => { controller.abort(); }, options.handshakeMs);
  const signal = cancelled === undefined ? controller.signal : AbortSignal.any([cancelled, controller.signal]);
  const aborted = (): boolean => signal.aborted;
  try {
    if (aborted()) return err(providerError('WebSocket handshake ended', { reason: 'handshake_cancelled' }));
    const material = await withDeadline(options.material.read(target.secretId, selection), signal);
    if (material === null) return err(providerError('WebSocket handshake timed out', { reason: 'handshake_timeout' }));
    if (!material.ok) return material;
    const { secret, value, pool, scrubValues, version } = material.value;
    if (secret.configVersion !== target.configVersion) return err(staleTarget('The secret binding changed'));
    const rule = websocketRule(secret, target);
    if (rule === undefined || value.kind !== 'token') return err(forbidden('The secret does not allow this WebSocket destination'));
    if (aborted()) return err(providerError('WebSocket handshake timed out', { reason: 'handshake_timeout' }));
    const answers = await withDeadline(options.resolver.resolve(rule.host).catch(() => []), signal);
    const chosen = answers?.[0];
    if (chosen === undefined) return err(providerError('The host name did not resolve', { reason: 'dns_failed' }));
    if (!answers?.every((answer) => options.addressPolicy.allows(answer.address))) {
      return err(egressRefused('The host resolves to an address the bridge never calls', { reason: 'blocked_address' }));
    }
    const lookup: LookupFunction = (_name, _opts, callback) => { callback(null, chosen.address, chosen.family); };
    const settings = {
      ca: [...rootCertificates],
      rejectUnauthorized: true,
      servername: rule.scheme === 'https' ? rule.host : undefined,
      family: chosen.family,
      autoSelectFamily: false,
      lookup,
      followRedirects: false,
      maxPayload: options.maxFrameBytes,
      maxFragments: 1024,
      maxBufferedChunks: 1024,
      perMessageDeflate: false,
    };
    const scrubber = createScrubber({ pool, name: secret.name, values: scrubValues.concat(value) });
    const scrub = (text: string): string | null => {
      const cleaned = scrubber.scrubBody(text, 'application/json');
      if (cleaned.body.encoding !== 'json') return null;
      const encoded = JSON.stringify(cleaned.body.value);
      return scrubber.holdsFoldedValue(encoded) ? null : encoded;
    };
    const connected = await authenticate(new Ws(`${target.origin}${target.path}`, settings), value.value, signal, scrub, options);
    return connected.ok ? ok({ ...connected.value, version }) : connected;
  } finally {
    clearTimeout(timer);
  }
};

export interface WebsocketUpgrade {
  signal: AbortSignal;
  accept: (open: (client: Ws) => void) => void;
}

const reject = async (socket: Socket, response: Response): Promise<void> => {
  const body = await response.text();
  const status = `${String(response.status)} ${STATUS_CODES[response.status] ?? ''}`;
  socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: ${String(Buffer.byteLength(body))}\r\n\r\n${body}`);
};

export const attachWebsocketUpgrade = (
  server: unknown,
  path: string,
  basePath: string,
  limits: WebsocketLimits,
  route: (request: Request, bindings: { incoming: IncomingMessage; websocket: WebsocketUpgrade }) => Response | Promise<Response>,
): void => {
  if (!(server instanceof Server)) throw new Error('WebSocket requires an HTTP/1 listener');
  const wsServer = new WebSocketServer({ noServer: true, maxPayload: limits.maxFrameBytes, maxFragments: 1024, maxBufferedChunks: 1024, perMessageDeflate: false });
  server.on('close', () => { wsServer.close(); });
  server.on('upgrade', (incoming: IncomingMessage, socket: unknown, head: Buffer) => {
    if (!(socket instanceof Socket)) return;
    socket.on('error', () => socket.destroy());
    const controller = new AbortController();
    const close = (): void => { controller.abort(); };
    socket.once('close', close);
    const timer = setTimeout(() => socket.destroy(), Math.min(limits.handshakeMs * 2, 2_147_483_647));
    const handle = async (): Promise<void> => {
      const headers = new Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (typeof value === 'string') headers.set(name, value);
      }
      if (incoming.url === undefined || !incoming.url.startsWith('/') || incoming.url.startsWith('//') || incoming.url.includes('\\')) return void socket.destroy();
      const url = new URL(incoming.url, 'http://localhost');
      if (url.pathname === `${basePath}${path}`) url.pathname = path;
      if (url.pathname !== path) return void socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      if (incoming.method !== 'GET' || headers.get('upgrade')?.toLowerCase() !== 'websocket' || headers.get('sec-websocket-version') !== '13' || !/^[\w+/]{22}==$/u.test(headers.get('sec-websocket-key') ?? '')) {
        return void socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      }
      let open: ((client: Ws) => void) | null = null;
      const take = (): ((client: Ws) => void) | null => open;
      const response = await route(new Request(url, { headers }), {
        incoming,
        websocket: { signal: controller.signal, accept: (callback) => { open = callback; } },
      });
      const accepted = take();
      if (response.status !== 204 || accepted === null) return reject(socket, response);
      if (socket.destroyed) return;
      wsServer.handleUpgrade(incoming, socket, head, (client) => {
        socket.off('close', close);
        accepted(client);
      });
    };
    void handle().catch(() => socket.destroy()).finally(() => { clearTimeout(timer); });
  });
};
