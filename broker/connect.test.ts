import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createConnection, type Server as NetServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { expect, it } from 'vitest';

import { selfSignedCertificate } from '../e2e/self-signed-certificate.js';

import { connectExchange } from './connect.ts';

const bind = async (server: NetServer) => {
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('Missing loopback address');
  return address.port;
};

const close = (server: Server | NetServer) => new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
const run = promisify(execFile);

it('asks the configured proxy for CONNECT before attempting provider TLS', async () => {
  const observed: Array<{ target: string | undefined; auth: string | undefined }> = [];
  const server = createServer();
  server.on('connect', (request, socket) => {
    observed.push({ target: request.url, auth: request.headers.authorization });
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
  });
  const port = await bind(server);
  try {
    const exchange = connectExchange(new URL(`http://127.0.0.1:${port}`), new URL('https://provider.invalid'), 'fake-provider-token');
    await expect(exchange({ method: 'GET', path: '/api/states' })).rejects.toThrow('Provider unavailable');
    expect(observed).toEqual([{ target: 'provider.invalid:443', auth: undefined }]);
  } finally {
    await close(server);
  }
});

it('sends the bearer only to the TLS provider through an accepted CONNECT tunnel', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-connect-tls-'));
  const hostname = 'provider.invalid';
  const token = 'fake-provider-tunnel-token';
  const payload = '[{"entity_id":"camera.front","state":"idle"}]';
  const observedProxy: Array<{ target: string | undefined; authorization: string | undefined; proxyAuthorization: string | undefined }> = [];
  const observedProvider: Array<{ path: string | undefined; authorization: string | undefined }> = [];
  const sockets = new Set<Socket>();
  const { cert, key } = selfSignedCertificate(hostname);
  const provider = createHttpsServer({ cert, key }, (request, response) => {
    observedProvider.push({ path: request.url, authorization: request.headers.authorization });
    response.writeHead(200, { 'content-type': 'application/json' }).end(payload);
  });
  const proxy = createServer();
  try {
    const providerPort = await bind(provider);
    proxy.on('connect', (request, socket: Socket, head: Buffer) => {
      observedProxy.push({ target: request.url, authorization: request.headers.authorization, proxyAuthorization: request.headers['proxy-authorization'] });
      sockets.add(socket);
      const upstream = createConnection({ host: '127.0.0.1', port: providerPort }, () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.byteLength > 0) upstream.write(head);
        socket.pipe(upstream).pipe(socket);
      });
      sockets.add(upstream);
      socket.on('error', () => { upstream.destroy(); });
      upstream.on('error', () => { socket.destroy(); });
    });
    const proxyPort = await bind(proxy);
    const certificate = join(dir, 'ca.pem');
    await writeFile(certificate, cert);
    const exchangeUrl = new URL('./connect.ts', import.meta.url);
    const code = `
      import { text } from 'node:stream/consumers';
      const { connectExchange } = await import(process.argv[1]);
      const exchange = connectExchange(new URL(process.argv[2]), new URL(process.argv[3]), process.argv[4]);
      const result = await exchange({ method: 'GET', path: '/api/states' });
      try {
        process.stdout.write(JSON.stringify({ ok: result.ok, body: await text(result.body) }));
      } finally {
        result.close();
      }
    `;
    const { stdout, stderr } = await run(process.execPath, ['--input-type=module', '--eval', code, exchangeUrl.href,
      `http://127.0.0.1:${proxyPort}`, `https://${hostname}`, token], { env: { NODE_EXTRA_CA_CERTS: certificate }, timeout: 10_000 });
    expect(stderr).toBe('');
    expect(JSON.parse(stdout)).toEqual({ ok: true, body: payload });
    expect(observedProxy).toEqual([{ target: `${hostname}:443`, authorization: undefined, proxyAuthorization: undefined }]);
    expect(observedProvider).toEqual([{ path: '/api/states', authorization: `Bearer ${token}` }]);
  } finally {
    for (const socket of sockets) socket.destroy();
    await Promise.all([close(proxy), close(provider), rm(dir, { recursive: true, force: true })]);
  }
}, 15_000);
