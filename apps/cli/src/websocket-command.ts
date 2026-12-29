import { z } from 'zod';

import type { createApiClient } from '#core/client/index.js';
import {
  homeAssistantAuthOkSchema,
  homeAssistantAuthRequiredSchema,
  homeAssistantCommandSchema,
  homeAssistantUpstreamFrameSchema,
  websocketPendingSchema,
  websocketUpgradeSchema,
  type ProjectGetOutput,
  type WebsocketUpgradeInput,
} from '#core/contract/index.js';
import { err, forbidden, interrupted, notFound, ok, providerError, validation, type AppError, type Result } from '#core/domain/index.js';

import { ownerWaitLine } from './live-waits.js';
import { connectBridge, frameJson, linkSockets, openLocalListener } from './websocket-transport.js';

type Api = ReturnType<typeof createApiClient>;
type CurrentApi = () => Promise<Result<{ api: Api; credential: string }, AppError>>;
type WaitForProject = (api: Api, id: string, timeoutSeconds: number, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;

export const websocketBridgeRefusal = (server: string): AppError | null => {
  const url = new URL(server);
  const loopback = url.hostname === 'localhost' || url.hostname === '[::1]' || /^127(?:\.\d{1,3}){3}$/u.test(url.hostname);
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') return validation('Invalid bridge URL for WebSocket');
  return url.protocol === 'https:' || (url.protocol === 'http:' && loopback) ? null : validation('WebSocket requires an HTTPS bridge or an HTTP loopback bridge');
};

const optionsSchema = z.object({ secret: z.string().regex(/^(?:[a-z0-9][a-z0-9-]{0,62}\/)?[a-z0-9][a-z0-9-]{0,62}$/u) });
const listenSchema = z.string().regex(/^(127\.0\.0\.1|\[::1\]):\d{1,5}$/u).transform((value) => {
  const index = value.lastIndexOf(':');
  return { host: value.slice(0, index).replace(/^\[|\]$/gu, ''), port: Number(value.slice(index + 1)) };
}).refine(({ port }) => port <= 65_535);
const targetOptions = { origin: z.string().optional(), path: z.string().optional() };
const exactBrowserOrigin = z.string().refine((value) => {
  const url = URL.parse(value);
  return url !== null && (url.protocol === 'https:' || url.protocol === 'http:') && url.origin === value && !value.includes('*');
});
const sendOptionsSchema = optionsSchema.extend({
  ...targetOptions,
  message: z.unknown(),
  count: z.coerce.number().int().min(1).max(10_000),
  timeout: z.coerce.number().min(0.1).max(3600),
});
const sendMessageSchema = z.string().min(1).max(1_048_576)
  .transform((text) => frameJson(Buffer.from(text)))
  .pipe(homeAssistantCommandSchema)
  .refine(({ type }) => type !== 'auth');
const proxyOptionsSchema = optionsSchema.extend({ ...targetOptions, listen: listenSchema, allowOrigin: exactBrowserOrigin.optional() });

const destination = async (api: Api, ref: string, filter: { origin?: string | undefined; path?: string | undefined }): Promise<Result<WebsocketUpgradeInput, AppError>> => {
  const [head, tail] = ref.split('/');
  const secret = tail ?? head;
  const available = await api.secretsAvailable();
  if (!available.ok) return available;
  const candidates = available.value
    .filter((item) => item.name === secret && (tail === undefined || item.pool === head))
    .flatMap((item) => (item.websocketTargets ?? [])
      .filter((pair) => (filter.origin === undefined || filter.origin === pair.origin) && (filter.path === undefined || filter.path === pair.path))
      .map((pair) => ({ pool: item.pool, secret, ...pair })));
  const pairs = new Map(candidates.map((candidate) => [JSON.stringify(candidate), candidate]));
  if (pairs.size === 0) return err(notFound('No granted Home Assistant WebSocket destination matches this selection'));
  if (new Set(candidates.map((candidate) => candidate.pool)).size > 1) return err(validation('Secret name is ambiguous; use <pool>/<name>'));
  if (pairs.size !== 1) return err(validation('WebSocket destination is ambiguous; use --origin and/or --path'));
  const parsed = websocketUpgradeSchema.safeParse(pairs.values().next().value);
  return parsed.success ? ok(parsed.data) : err(validation('Invalid WebSocket destination'));
};

const createOpen = (
  initialApi: Api, target: WebsocketUpgradeInput, wait: WaitForProject, notice: (text: string) => void, seconds: number,
  currentApi: CurrentApi = () => Promise.resolve(ok({ api: initialApi, credential: '' })),
) => {
  let api = initialApi;
  let credential: string | undefined;
  let projectId: string | undefined;
  const attempt = async () => {
    const current = await currentApi();
    if (!current.ok) return current;
    if (current.value.credential !== credential) projectId = undefined;
    ({ api, credential } = current.value);
    const result = await connectBridge(await api.websocketUpgrade({ ...target, projectId }));
    if (result.ok || result.error.code === 'approval_invalid' || result.error.code === 'not_found') projectId = undefined;
    return result;
  };
  return async (signal?: AbortSignal) => {
    if (signal?.aborted === true) return err(interrupted('Local WebSocket client disconnected'));
    const initial = await attempt();
    if (initial.ok || (initial.error.code !== 'approval_required' && initial.error.code !== 'conflict')) return initial;
    const pending = websocketPendingSchema.safeParse(initial.error.details);
    if (!pending.success) return initial;
    const previous = projectId;
    projectId = pending.data.projectId;
    if (pending.data.awaiting === 'owner' && previous !== projectId) notice(ownerWaitLine('project', projectId));
    const disconnected = (): boolean => signal?.aborted === true;
    if (disconnected()) return err(interrupted('Local WebSocket client disconnected'));
    const waited = await wait(api, projectId, seconds, signal);
    if (!waited.ok) {
      if (waited.error.code === 'not_found' || waited.error.code === 'approval_invalid') projectId = undefined;
      return waited;
    }
    if (waited.value.project.status !== 'executed') {
      projectId = undefined;
      return err(forbidden('The project did not authorize a WebSocket session'));
    }
    return disconnected() ? err(interrupted('Local WebSocket client disconnected')) : attempt();
  };
};

export const sendWebsocket = async (
  api: Api, raw: unknown, wait: WaitForProject, notice: (text: string) => void, write: (text: string) => void,
): Promise<Result<void, AppError>> => {
  const options = sendOptionsSchema.safeParse(raw);
  if (!options.success) return err(validation('Invalid WebSocket send options'));
  const message = sendMessageSchema.safeParse(options.data.message);
  if (!message.success) return err(validation('Expected --message to be a Home Assistant JSON object with an integer id and a type other than auth'));
  const target = await destination(api, options.data.secret, options.data);
  if (!target.ok) return target;
  const connected = await createOpen(api, target.value, wait, notice, options.data.timeout)();
  if (!connected.ok) return connected;
  const peer = connected.value;
  const { count, timeout } = options.data;
  return new Promise((resolve) => {
    let stage: 'required' | 'ok' | 'reply' = 'required';
    let received = 0;
    const finish = (result: Result<void, AppError>): void => {
      resolve(result);
      clearTimeout(timer);
      peer.terminate();
    };
    const timer = setTimeout(() => { finish(err(providerError('Timed out waiting for Home Assistant WebSocket replies'))); }, timeout * 1000);
    peer.on('error', () => { finish(err(providerError('The bridge WebSocket failed'))); });
    peer.once('close', () => { finish(err(providerError('The bridge WebSocket closed before all replies arrived'))); });
    peer.on('message', (data, binary) => {
      if (binary) { finish(err(providerError('The bridge sent a binary frame'))); return; }
      const json = frameJson(data);
      if (stage === 'required' && homeAssistantAuthRequiredSchema.safeParse(json).success) {
        stage = 'ok';
        peer.send(JSON.stringify({ type: 'auth', access_token: 'ztab-local-placeholder' }));
        return;
      }
      if (stage === 'ok' && homeAssistantAuthOkSchema.safeParse(json).success) {
        stage = 'reply';
        peer.send(JSON.stringify(message.data));
        return;
      }
      const parsed = homeAssistantUpstreamFrameSchema.safeParse(json);
      if (stage !== 'reply' || !parsed.success) { finish(err(providerError('Unexpected Home Assistant WebSocket message'))); return; }
      for (const item of Array.isArray(parsed.data) ? parsed.data : [parsed.data]) {
        write(JSON.stringify(item));
        if (++received === count) { finish(ok(undefined)); return; }
      }
    });
    peer.resume();
  });
};

export const proxyWebsocket = async (
  api: Api, raw: unknown, wait: WaitForProject, notice: (text: string) => void, signal: AbortSignal, currentApi?: CurrentApi,
) => {
  const options = proxyOptionsSchema.safeParse(raw);
  if (!options.success) return err(validation('Expected a secret, a loopback listener (127.0.0.1:<port> or [::1]:<port>) and, if set, one exact HTTP(S) browser origin'));
  const target = await destination(api, options.data.secret, options.data);
  if (!target.ok) return target;
  const { host, port } = options.data.listen;
  const listener = await openLocalListener(host, port, options.data.allowOrigin);
  if (!listener.ok) return listener;
  const { server, path } = listener.value;
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    return err(providerError('The WebSocket listener has no local port'));
  }
  const stop = (): void => {
    for (const peer of server.clients) peer.terminate();
    server.close();
  };
  if (signal.aborted) {
    stop();
    return err(forbidden('WebSocket listener was interrupted'));
  }
  signal.addEventListener('abort', stop, { once: true });
  server.once('close', () => { signal.removeEventListener('abort', stop); });
  const open = createOpen(api, target.value, wait, notice, 30, currentApi);
  let opening = Promise.resolve();
  server.on('connection', (local) => {
    const controller = new AbortController();
    const isOpen = (): boolean => local.readyState === local.OPEN;
    local.once('close', () => { controller.abort(); });
    local.on('error', () => { local.terminate(); });
    const earlyMessage = (): void => { local.close(1008, 'expected_bridge_handshake'); };
    local.once('message', earlyMessage);
    opening = opening.then(async () => {
      if (!isOpen()) return;
      const remote = await open(controller.signal);
      if (!remote.ok) {
        if (!isOpen()) return;
        notice(`ztab: ${remote.error.code}: ${remote.error.message}`);
        local.close(1013, 'bridge_upgrade_refused');
        return;
      }
      if (!isOpen()) {
        remote.value.terminate();
        return;
      }
      local.off('message', earlyMessage);
      linkSockets(local, remote.value);
    }).catch(() => { local.close(1011, 'bridge_upgrade_failed'); });
  });
  return ok({ url: `ws://${host === '::1' ? '[::1]' : host}:${String(address.port)}${path}` });
};
