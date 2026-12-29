import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import Ws, { WebSocketServer } from 'ws';
import { z } from 'zod';

import { projectGetOutputSchema } from '#core/contract/index.js';
import { createApiClient } from '#core/client/index.js';
import { err, notFound, ok } from '#core/domain/index.js';

import { runCli } from './cli.js';
import { proxyWebsocket, sendWebsocket, websocketBridgeRefusal } from './websocket-command.js';
import * as websocketTransport from './websocket-transport.js';
import { linkSockets } from './websocket-transport.js';

const secret = {
  pool: 'apis', name: 'ha', approvalPolicy: 'auto',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'ha.example.test', scheme: 'https' }],
  websocketTargets: [{ origin: 'wss://ha.example.test', path: '/api/websocket' }],
};
const send = { secret: 'apis/ha', count: 1, timeout: 0.1, message: '{"id":1,"type":"get_states"}' };
const proxy = { secret: 'apis/ha', listen: '127.0.0.1:0', path: '/api/websocket' };
const projectId = '00000000-0000-4000-8000-000000000001';
const wait = () => Promise.resolve(err(notFound('Approval fixture not approved')));
const notice = () => undefined;
const write = () => undefined;

const client = (data: unknown = [secret], baseUrl = 'http://127.0.0.1:0') => createApiClient({
  baseUrl,
  fetchImpl: () => Promise.resolve(Response.json({ ok: true, data })),
});

const address = (server: { address: () => string | null | { port: number } }): string => {
  const value = server.address();
  if (value === null || typeof value === 'string') throw new Error('Expected TCP address');
  return `http://127.0.0.1:${String(value.port)}`;
};

const withRefusal = async (body: string, run: (baseUrl: string) => Promise<void>): Promise<void> => {
  const server = createServer();
  server.on('upgrade', (_request, socket) => {
    socket.end(`HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ${String(Buffer.byteLength(body))}\r\n\r\n${body}`);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    await run(address(server));
  } finally {
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
  }
};

const withStub = async (behavior: 'binary' | 'unexpected' | 'silent' | 'closed' | 'coalesced', run: (baseUrl: string) => Promise<void>): Promise<void> => {
  const server = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  await once(server, 'listening');
  server.on('connection', (ws) => {
    ws.on('error', () => undefined);
    if (behavior === 'closed') {
      ws.close();
    } else if (behavior === 'binary') {
      ws.send(Buffer.from('not text'));
    } else if (behavior === 'unexpected') {
      ws.send('{"type":"unknown"}');
    } else if (behavior === 'coalesced') {
      ws.send('{"type":"auth_required","ha_version":"2026.12.0"}');
      ws.once('message', () => {
        ws.send('{"type":"auth_ok","ha_version":"2026.12.0"}');
        ws.once('message', () => { ws.send('[{"id":null,"type":"result","success":false,"error":{"code":"invalid_format"}},{"id":2,"type":"event"}]'); });
      });
    }
  });
  try {
    await run(address(server));
  } finally {
    for (const ws of server.clients) ws.terminate();
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
  }
};

const withRelay = async (run: (local: Ws, remote: Ws, left: Ws, right: Ws) => Promise<void>): Promise<void> => {
  const server = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  await once(server, 'listening');
  const url = address(server).replace('http:', 'ws:');
  const connect = async (): Promise<[Ws, Ws]> => {
    const accept = once(server, 'connection');
    const client = new Ws(url);
    client.on('error', () => undefined);
    const peer: unknown = (await accept)[0];
    if (!(peer instanceof Ws)) throw new Error('Expected fixture socket');
    await once(client, 'open');
    return [client, peer];
  };
  const [local, left] = await connect();
  const [remote, right] = await connect();
  try {
    linkSockets(left, right);
    await run(local, remote, left, right);
  } finally {
    for (const ws of server.clients) ws.terminate();
    local.terminate();
    remote.terminate();
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
  }
};

describe('WebSocket command boundaries', () => {
  it('accepts bridge HTTPS and loopback HTTP but refuses cleartext remote and URLs carrying a credential', () => {
    expect(websocketBridgeRefusal('https://bridge.example.test/ztab')).toBeNull();
    expect(websocketBridgeRefusal('http://localhost:9000')).toBeNull();
    expect(websocketBridgeRefusal('http://bridge.example.test')).toMatchObject({ code: 'validation' });
    expect(websocketBridgeRefusal('https://user:dummy@bridge.example.test')).toMatchObject({ code: 'validation' });
  });

  it('refuses invalid messages and unusable secret discovery results before connecting', async () => {
    for (const raw of [{ ...send, count: 0 }, { ...send, message: '{' }, { ...send, message: '[{"type":"auth","access_token":"dummy"}]' }]) {
      expect(await sendWebsocket(client(), raw, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'validation' } });
    }
    expect(await sendWebsocket(client([]), send, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(await sendWebsocket(client([secret, { ...secret, pool: 'second' }]), { ...send, secret: 'ha' }, wait, notice, write)).toMatchObject({ ok: false, error: { message: 'Secret name is ambiguous; use <pool>/<name>' } });
    expect(await sendWebsocket(client([{ ...secret, websocketTargets: [...secret.websocketTargets, { origin: 'wss://second.example.test', path: '/api/websocket' }] }]), send, wait, notice, write)).toMatchObject({ ok: false, error: { message: 'WebSocket destination is ambiguous; use --origin and/or --path' } });
    const invalid = createApiClient({ baseUrl: 'http://127.0.0.1:0', fetchImpl: () => Promise.reject(new Error('offline')) });
    expect(await sendWebsocket(invalid, send, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(await proxyWebsocket(client(), { ...proxy, path: '/wrong' }, wait, notice, new AbortController().signal)).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('does not open a bridge or retry a destination for an inactive approval or unsupported local origin', async () => {
    expect(await sendWebsocket(client([{ ...secret, websocketTargets: undefined }]), send, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'not_found' } });
    for (const allowOrigin of ['ftp://browser.invalid', 'https://browser.invalid/path']) {
      expect(await proxyWebsocket(client(), { ...proxy, allowOrigin }, wait, notice, new AbortController().signal))
        .toMatchObject({ ok: false, error: { code: 'validation' } });
    }
    const inactive = projectGetOutputSchema.parse({ project: {
      id: projectId, name: 'Canceled fixture', credentialId: projectId, status: 'cancelled', connectionId: null,
      note: null, createdAt: null, submittedAt: null, decidedAt: null, startedAt: null, finishedAt: null, expiresAt: null,
      projectHash: null, previewedAt: null, boundExecutionMode: null, boundAllowHighRiskAuto: null,
    }, operations: [] });
    const body = JSON.stringify({ ok: false, error: { code: 'approval_required', message: 'not approved', details: { projectId, awaiting: 'owner' } } });
    await withRefusal(body, async (baseUrl) => {
      const api = client([secret], baseUrl);
      const upgrades = vi.spyOn(api, 'websocketUpgrade');
      expect(await sendWebsocket(api, send, () => Promise.resolve(ok(inactive)), notice, write)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
      expect(upgrades).toHaveBeenCalledOnce();
    });
  });

  it('refuses a local listener without a bound port and formats IPv6 loopback without widening the listener', async () => {
    const dryListener = new WebSocketServer({ noServer: true });
    vi.spyOn(dryListener, 'address').mockReturnValue(null);
    const open = vi.spyOn(websocketTransport, 'openLocalListener').mockResolvedValueOnce(ok({ server: dryListener, path: '/test' }));
    const controller = new AbortController();
    try {
      expect(await proxyWebsocket(client(), proxy, wait, notice, controller.signal)).toMatchObject({ ok: false, error: { code: 'provider_error' } });
      const ipv6 = await proxyWebsocket(client(), { ...proxy, listen: '[::1]:0' }, wait, notice, controller.signal);
      if (!ipv6.ok) throw new Error(ipv6.error.message);
      expect(ipv6.value.url).toMatch(/^ws:\/\/\[::1\]:[1-9][0-9]*\//u);
    } finally {
      open.mockRestore();
      controller.abort();
    }
  });

  it('can select one explicitly granted origin and path when multiple targets exist', async () => {
    await withStub('coalesced', async (baseUrl) => {
      const target = { origin: 'wss://second.example.test', path: '/custom/ws' };
      const api = client([{ ...secret, websocketTargets: [...secret.websocketTargets, target] }], baseUrl);
      const upgrades = vi.spyOn(api, 'websocketUpgrade');
      expect(await sendWebsocket(api, { ...send, ...target }, wait, notice, write)).toEqual({ ok: true, value: undefined });
      expect(upgrades).toHaveBeenCalledExactlyOnceWith({ pool: 'apis', secret: 'ha', projectId: undefined, ...target });
    });
  });

  it('fails safely on malformed and oversized upgrade refusals and denied approval', async () => {
    for (const body of ['not json', 'x'.repeat(65_537), JSON.stringify({ ok: true, data: {} })]) {
      await withRefusal(body, async (baseUrl) => {
        expect(await sendWebsocket(client([secret], baseUrl), send, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'provider_error' } });
      });
    }
    await withRefusal(JSON.stringify({ ok: false, error: { code: 'approval_required', message: 'not approved', details: { projectId, awaiting: 'owner' } } }), async (baseUrl) => {
      expect(await sendWebsocket(client([secret], baseUrl), send, wait, notice, write)).toMatchObject({ ok: false, error: { message: 'Approval fixture not approved' } });
    });
    await withRefusal(JSON.stringify({ ok: false, error: { code: 'conflict', message: 'different conflict' } }), async (baseUrl) => {
      expect(await sendWebsocket(client([secret], baseUrl), send, wait, notice, write)).toMatchObject({ ok: false, error: { message: 'different conflict' } });
    });
  });

  it.each(['binary', 'unexpected', 'silent', 'closed'] as const)('reports a %s bridge response as a provider error', async (behavior) => {
    await withStub(behavior, async (baseUrl) => {
      expect(await sendWebsocket(client([secret], baseUrl), send, wait, notice, write)).toMatchObject({ ok: false, error: { code: 'provider_error' } });
    });
  });

  it('prints separate reply lines for coalesced frames and releases an aborted proxy listener', async () => {
    await withStub('coalesced', async (baseUrl) => {
      const output = vi.fn();
      expect(await sendWebsocket(client([secret], baseUrl), { ...send, count: 2, timeout: 2 }, wait, notice, output)).toEqual({ ok: true, value: undefined });
      expect(output.mock.calls).toEqual([['{"id":null,"type":"result","success":false,"error":{"code":"invalid_format"}}'], ['{"id":2,"type":"event"}']]);
    });
    const controller = new AbortController();
    controller.abort();
    expect(await proxyWebsocket(client(), proxy, wait, notice, controller.signal)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('refuses occupied loopback ports and closes a proxy when the bridge refuses the upgrade', async () => {
    await withRefusal(JSON.stringify({ ok: false, error: { code: 'forbidden', message: 'not granted' } }), async (baseUrl) => {
      const port = new URL(baseUrl).port;
      const controller = new AbortController();
      try {
        expect(await proxyWebsocket(client(), { ...proxy, listen: `127.0.0.1:${port}` }, wait, notice, controller.signal)).toMatchObject({ ok: false, error: { code: 'provider_error' } });
        const result = await proxyWebsocket(client([secret], baseUrl), proxy, wait, notice, controller.signal);
        if (!result.ok) throw new Error(result.error.message);
        const socket = new Ws(result.value.url);
        expect(z.number().parse((await once(socket, 'close'))[0])).toBe(1013);
      } finally {
        controller.abort();
      }
    });
  });

  it('requires the private local URL and allows only an explicitly trusted browser origin', async () => {
    const trusted = 'https://trusted.example.test';
    await withStub('coalesced', async (baseUrl) => {
      const api = client([secret], baseUrl);
      const upgrades = vi.spyOn(api, 'websocketUpgrade');
      const rejected = async (url: string, origin?: string): Promise<void> => {
        const peer = new Ws(url, origin === undefined ? {} : { origin });
        const cause: unknown = (await once(peer, 'error'))[0];
        expect(cause).toMatchObject({ message: 'Unexpected server response: 401' });
      };
      const controller = new AbortController();
      try {
        for (const allowOrigin of ['*', 'null', 'https://*.example.test']) {
          expect(await proxyWebsocket(api, { ...proxy, allowOrigin }, wait, notice, controller.signal)).toMatchObject({ ok: false, error: { code: 'validation' } });
        }
        const defaultProxy = await proxyWebsocket(api, proxy, wait, notice, controller.signal);
        const browser = await proxyWebsocket(api, { ...proxy, allowOrigin: trusted }, wait, notice, controller.signal);
        if (!browser.ok || !defaultProxy.ok) throw new Error('Expected two local listeners');
        const url = new URL(browser.value.url);
        await rejected(browser.value.url, 'https://outside.example.test');
        await rejected(browser.value.url, 'null');
        await rejected(`${url.origin}/api/websocket`);
        await rejected(`${url.origin}/${'x'.repeat(43)}/api/websocket`, trusted);
        await rejected(defaultProxy.value.url, trusted);
        expect(upgrades).not.toHaveBeenCalled();
        const peer = new Ws(browser.value.url, { origin: trusted });
        try {
          expect((await once(peer, 'message'))[0]).toEqual(Buffer.from('{"type":"auth_required","ha_version":"2026.12.0"}'));
          expect(upgrades).toHaveBeenCalledExactlyOnceWith({ pool: 'apis', secret: 'ha', origin: 'wss://ha.example.test', path: '/api/websocket', projectId: undefined });
        } finally {
          peer.terminate();
        }
      } finally {
        controller.abort();
      }
    });
  });

  it('relays bounded empty activity Pings only while a quiet local client sends controls', async () => {
    const server = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    const controller = new AbortController();
    await once(server, 'listening');
    const sizes: number[] = [];
    server.on('connection', (ws) => {
      let idle: ReturnType<typeof setTimeout>;
      const reset = (): void => {
        clearTimeout(idle);
        idle = setTimeout(() => { ws.close(1008, 'idle_timeout'); }, 650);
      };
      ws.on('ping', (data) => { sizes.push(data.length); reset(); });
      ws.once('close', () => { clearTimeout(idle); });
      ws.send('{"type":"auth_required","ha_version":"2026.12.0"}');
      ws.once('message', () => {
        ws.send('{"type":"auth_ok","ha_version":"2026.12.0"}');
        ws.once('message', () => {
          ws.send('{"id":1,"type":"result","success":true}');
          reset();
        });
      });
      reset();
    });
    try {
      const listener = await proxyWebsocket(client([secret], address(server)), proxy, wait, notice, controller.signal);
      if (!listener.ok) throw new Error(listener.error.message);
      const local = new Ws(listener.value.url);
      const closed = once(local, 'close');
      await once(local, 'message');
      local.send('{"type":"auth","access_token":"dummy"}');
      await once(local, 'message');
      local.send('{"id":1,"type":"subscribe_entities"}');
      expect((await once(local, 'message'))[0]).toEqual(Buffer.from('{"id":1,"type":"result","success":true}'));
      const controls = setInterval(() => {
        if (local.readyState === Ws.OPEN) {
          local.ping('private ping');
          local.pong('private pong');
        }
      }, 50);
      try {
        await new Promise((resolve) => setTimeout(resolve, 850));
        expect(local.readyState).toBe(Ws.OPEN);
        expect(sizes.length).toBeGreaterThanOrEqual(2);
        expect(sizes.length).toBeLessThanOrEqual(4);
        expect(sizes.every((size) => size === 0)).toBe(true);
      } finally {
        clearInterval(controls);
      }
      expect((await closed)[0]).toBe(1008);
    } finally {
      controller.abort();
      for (const peer of server.clients) peer.terminate();
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    }
  });

  it('closes both proxy relay directions on binary data, buffers, and nonstandard close codes', async () => {
    await withRelay(async (local, remote) => {
      const closed = Promise.all([once(local, 'close'), once(remote, 'close')]);
      local.send(Buffer.from('binary'));
      expect((await closed).map((args) => z.number().parse(args[0]))).toEqual([1003, 1003]);
    });
    await withRelay(async (local, remote, left) => {
      let message = once(remote, 'message');
      left.emit('message', [Buffer.from('first'), Buffer.from('second')], false);
      expect((await message)[0]).toEqual(Buffer.from('firstsecond'));
      message = once(remote, 'message');
      left.emit('message', Uint8Array.of(42).buffer, false);
      expect((await message)[0]).toEqual(Buffer.from('*'));
      const closed = Promise.all([once(local, 'close'), once(remote, 'close')]);
      left.emit('message', Buffer.alloc(1_048_577), false);
      expect((await closed).map((args) => z.number().parse(args[0]))).toEqual([1009, 1009]);
    });
    await withRelay(async (local, remote, left, right) => {
      const closed = Promise.all([once(local, 'close'), once(remote, 'close')]);
      right.close(4000);
      left.emit('message', Buffer.from('discard after close'), false);
      expect((await closed).map((args) => z.number().parse(args[0]))).toEqual([1011, 4000]);
    });
  });

});

const tokenA = 'ztab_fixture-token-a';
const tokenB = 'ztab_fixture-token-b';
const tokenC = 'ztab_fixture-token-c';
const authRequired = '{"type":"auth_required","ha_version":"2026.12.0"}';

interface RunningProxy {
  tokenFile: string;
  bearers: (string | undefined)[];
  upgrades: [string | undefined, string | null][];
  awaitOwnerFor: (token: string) => void;
  dial: () => Promise<{ local: Ws; closeCode: number | null }>;
  notices: () => string[];
}

const withCliProxy = async (
  source: (tokenFile: string) => { args?: string[]; env?: NodeJS.ProcessEnv },
  run: (running: RunningProxy) => Promise<void>,
): Promise<void> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-ws-token-'));
  const tokenFile = join(dir, 'agent-token');
  await writeFile(tokenFile, `${tokenA}\n`, { mode: 0o600 });
  const upgrades: [string | undefined, string | null][] = [];
  const awaitingOwner = new Set<string>();
  const pending = JSON.stringify({ ok: false, error: { code: 'approval_required', message: 'not approved', details: { projectId, awaiting: 'owner' } } });
  const bridge = new WebSocketServer({
    port: 0,
    host: '127.0.0.1',
    verifyClient: ({ req }, done) => {
      const bearer = req.headers.authorization;
      upgrades.push([bearer, new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('projectId')]);
      if (bearer !== undefined && awaitingOwner.has(bearer)) done(false, 409, pending, { 'Content-Type': 'application/json' });
      else done(true);
    },
  });
  await once(bridge, 'listening');
  const bearers: (string | undefined)[] = [];
  bridge.on('connection', (ws, request) => {
    bearers.push(request.headers.authorization);
    ws.on('message', (data) => { ws.send(`echo:${z.instanceof(Buffer).parse(data).toString('utf8')}`); });
    ws.send(authRequired);
  });
  const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  const stdout = vi.spyOn(process.stdout, 'write');
  const stderr = vi.spyOn(process.stderr, 'write');
  const before = process.listeners('SIGTERM');
  const locals: Ws[] = [];
  try {
    const { args = [], env = {} } = source(tokenFile);
    await runCli(['node', 'ztab', '--json', '--server', address(bridge), ...args, 'ws', 'proxy', '--secret', 'apis/ha'], {
      env,
      fetchImpl: () => Promise.resolve(Response.json({ ok: true, data: [secret] })),
    });
    const envelope = z.object({ data: z.object({ url: z.string() }) }).parse(JSON.parse(String(log.mock.calls[0]?.[0])));
    const dial = () => vi.waitFor(() => new Promise<{ local: Ws; closeCode: number | null }>((resolve, reject) => {
      const local = new Ws(envelope.data.url);
      locals.push(local);
      local.on('error', reject);
      local.once('message', () => { resolve({ local, closeCode: null }); });
      local.once('close', (closeCode) => { resolve({ local, closeCode }); });
    }), { timeout: 4000 });
    await run({
      tokenFile, bearers, upgrades, dial,
      awaitOwnerFor: (token) => { awaitingOwner.add(`Bearer ${token}`); },
      notices: () => error.mock.calls.map((call) => String(call[0])),
    });
    const printed = JSON.stringify([log, error, stdout, stderr].map((spy) => spy.mock.calls));
    expect(printed).not.toContain('fixture-token');
  } finally {
    for (const listener of process.listeners('SIGTERM')) if (!before.includes(listener)) listener('SIGTERM');
    for (const local of locals) local.terminate();
    for (const ws of bridge.clients) ws.terminate();
    await new Promise<void>((resolve) => { bridge.close(() => { resolve(); }); });
    for (const spy of [log, error, stdout, stderr]) spy.mockRestore();
    process.exitCode = undefined;
    await rm(dir, { recursive: true, force: true });
  }
};

const hangUp = async (local: Ws): Promise<void> => {
  const closed = once(local, 'close');
  local.close();
  await closed;
};

describe('ws proxy token source', () => {
  it.each([
    ['--token-file', (tokenFile: string) => ({ args: ['--token-file', tokenFile] })],
    ['ZTAB_TOKEN_FILE', (tokenFile: string) => ({ env: { ZTAB_TOKEN_FILE: tokenFile } })],
    ['ZTAB_TOKEN_FILE beside ZTAB_TOKEN', (tokenFile: string) => ({ env: { ZTAB_TOKEN_FILE: tokenFile, ZTAB_TOKEN: tokenC } })],
  ])('uses the rotated token from %s for a new connection and keeps the open session', async (_name, source) => {
    await withCliProxy(source, async ({ tokenFile, bearers, dial, notices }) => {
      const first = await dial();
      await writeFile(tokenFile, `${tokenB}\n`);
      const reply = once(first.local, 'message');
      first.local.send('still open');
      expect((await reply)[0]).toEqual(Buffer.from('echo:still open'));
      await hangUp(first.local);
      expect((await dial()).closeCode).toBeNull();
      expect(bearers).toEqual([`Bearer ${tokenA}`, `Bearer ${tokenB}`]);
      expect(notices()).toEqual([]);
    });
  });

  it.each([
    ['missing', null, 'ztab: validation: Could not read token file'],
    ['empty', '\n', 'ztab: validation: Token file does not contain a valid bearer token'],
    ['malformed', `${tokenB}\n${tokenB}\n`, 'ztab: validation: Token file does not contain a valid bearer token'],
  ])('refuses only the connection made while the token file is %s', async (_name, content, notice) => {
    await withCliProxy((tokenFile) => ({ args: ['--token-file', tokenFile] }), async ({ tokenFile, bearers, dial, notices }) => {
      await hangUp((await dial()).local);
      await (content === null ? rm(tokenFile) : writeFile(tokenFile, content));
      expect((await dial()).closeCode).toBe(1013);
      expect(bearers).toEqual([`Bearer ${tokenA}`]);
      expect(notices()).toEqual([notice]);
      await writeFile(tokenFile, `${tokenB}\n`);
      expect((await dial()).closeCode).toBeNull();
      expect(bearers).toEqual([`Bearer ${tokenA}`, `Bearer ${tokenB}`]);
    });
  });

  it('does not carry a pending approval of the previous token over to the rotated one', async () => {
    await withCliProxy((tokenFile) => ({ args: ['--token-file', tokenFile] }), async ({ tokenFile, upgrades, dial, awaitOwnerFor }) => {
      awaitOwnerFor(tokenA);
      expect((await dial()).closeCode).toBe(1013);
      expect((await dial()).closeCode).toBe(1013);
      await writeFile(tokenFile, `${tokenB}\n`);
      expect((await dial()).closeCode).toBeNull();
      expect(upgrades).toEqual([[`Bearer ${tokenA}`, null], [`Bearer ${tokenA}`, projectId], [`Bearer ${tokenB}`, null]]);
    });
  });

  it('keeps the token given by --token when the token file named in the environment changes', async () => {
    await withCliProxy((tokenFile) => ({ args: ['--token', tokenA], env: { ZTAB_TOKEN_FILE: tokenFile } }), async ({ tokenFile, bearers, dial }) => {
      await hangUp((await dial()).local);
      await writeFile(tokenFile, `${tokenB}\n`);
      expect((await dial()).closeCode).toBeNull();
      expect(bearers).toEqual([`Bearer ${tokenA}`, `Bearer ${tokenA}`]);
    });
  });

  it('reuses the token given by ZTAB_TOKEN for every connection when no token file is named', async () => {
    await withCliProxy(() => ({ env: { ZTAB_TOKEN: tokenA } }), async ({ bearers, dial, notices }) => {
      await hangUp((await dial()).local);
      expect((await dial()).closeCode).toBeNull();
      expect(bearers).toEqual([`Bearer ${tokenA}`, `Bearer ${tokenA}`]);
      expect(notices()).toEqual([]);
    });
  });
});
