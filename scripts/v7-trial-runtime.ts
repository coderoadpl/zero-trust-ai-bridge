import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { v7ImageCommand } from './smoke-v7-checks.ts';
import { announcedPort } from './smoke-v7-test-cluster.ts';
import { runV7Process } from './v7-fixture.ts';
import { isolationReady, stageV7TrialIsolation } from './v7-trial-isolation.ts';

const address = '127.0.0.1';
const relayName = 'relay.v7-trial.invalid';
const tailLimit = 65536;
const watchSentinel = (sentinel: string, surface: string) => {
  const pattern = Buffer.from(sentinel);
  if (!pattern.length) throw new Error('missing trial sentinel');
  let found = false;
  const stream = () => {
    let overlap = Buffer.alloc(0);
    return (chunk: Buffer | string) => {
      if (found) return;
      const next = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      found = next.includes(pattern) || Buffer.concat([overlap, next.subarray(0, pattern.length - 1)]).includes(pattern);
      overlap = Buffer.from(next.length >= pattern.length - 1 ? next.subarray(next.length - (pattern.length - 1)) :
        Buffer.concat([overlap, next]).subarray(-(pattern.length - 1)));
    };
  };
  const field = (value: string) => { stream()(value); };
  const assertClean = () => { if (found) throw new Error(`trial sentinel detected on ${surface}`); };
  return { stream, field, assertClean };
};

export const monitorV7TrialProcess = (child: ChildProcessWithoutNullStreams, sentinel: string) => {
  const logs = watchSentinel(sentinel, 'relay process output');
  let output = '';
  let isolated = false;
  let port: number | undefined;
  const stdout = logs.stream();
  child.stdout.on('data', (chunk: Buffer) => {
    stdout(chunk);
    if (port !== undefined) return;
    output = (output + chunk.toString('utf8')).slice(-tailLimit);
    isolated ||= output.includes(isolationReady);
    if (isolated) port = announcedPort(output);
    if (port !== undefined) output = '';
  });
  child.stderr.on('data', logs.stream());
  const closed = new Promise<number | null>((resolve) => {
    child.once('error', () => { resolve(null); });
    child.once('close', resolve);
  });
  return { ready: () => port, close: async () => {
    const code = await closed;
    logs.assertClean();
    if (code !== 0) throw new Error('trial relay did not stop cleanly');
  } };
};

export const startV7TrialPlane = async (settings: Record<string, string>, data: string, forbidden: readonly string[], sentinel: string) => {
  const { binary, args, clean } = await stageV7TrialIsolation(data, forbidden, v7ImageCommand.slice(1));
  const child = spawn(binary, args, { env: { ...Object.fromEntries(Object.entries(settings).filter(([name]) => name.startsWith('ZTAB_V7_'))),
    PATH: '/usr/bin:/bin', ZTAB_V7_DATA: '/data' } });
  child.stdin.on('error', () => undefined);
  const monitor = monitorV7TrialProcess(child, sentinel);
  const stop = async () => {
    child.stdin.end();
    const timer = setTimeout(() => child.kill('SIGKILL'), 7000);
    try { await monitor.close(); } finally { clearTimeout(timer); await clean(); }
  };
  try {
    for (let attempt = 0; attempt < 300; attempt++) {
      const port = monitor.ready();
      if (port !== undefined) return { port, stop };
      if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) break;
      await delay(100);
    }
    throw new Error('trial relay did not start in its isolated runtime');
  } catch (error) {
    await stop();
    throw error;
  }
};

export const startV7TrialTls = async (root: string) => {
  const cert = join(root, 'relay-tls.pem');
  const key = join(root, 'relay-tls.key');
  await runV7Process('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-noenc', '-days', '1',
    '-subj', '/CN=Disposable relay ingress', '-addext', `subjectAltName=IP:${address},DNS:${relayName}`, '-keyout', key, '-out', cert], { timeout: 5000 });
  let planePort: number | undefined;
  const authority: { current?: { relay: string; loopback: string } } = {};
  let watch: ReturnType<typeof watchSentinel> | undefined;
  const server = createServer({ cert: await readFile(cert), key: await readFile(key), minVersion: 'TLSv1.3' }, (incoming, outgoing) => {
    const active = watch;
    if (!active) { incoming.resume(); outgoing.writeHead(503).end(); return; }
    const target = incoming.url ?? '';
    active.field(target);
    active.field(target.replace(/%([a-f\d]{2})/giu, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))));
    incoming.rawHeaders.forEach(active.field);
    incoming.on('data', active.stream());
    incoming.once('end', () => { incoming.rawTrailers.forEach(active.field); });
    if (planePort === undefined) { incoming.resume(); outgoing.writeHead(503).end(); return; }
    if (!authority.current || (incoming.headers.host !== authority.current.relay && incoming.headers.host !== authority.current.loopback)) {
      incoming.resume(); outgoing.writeHead(404).end(); return;
    }
    const upstream = request({ hostname: address, port: planePort, method: incoming.method, path: incoming.url,
      headers: { ...incoming.headers, host: authority.current.relay },
      timeout: 10000 }, (response) => {
      response.rawHeaders.forEach(active.field);
      response.on('data', active.stream());
      response.once('end', () => { response.rawTrailers.forEach(active.field); });
      response.once('error', () => { outgoing.destroy(); });
      outgoing.writeHead(response.statusCode ?? 502, response.headers);
      response.pipe(outgoing);
    });
    upstream.once('error', () => { incoming.resume(); if (!outgoing.headersSent) outgoing.writeHead(502); outgoing.end(); });
    upstream.once('timeout', () => { upstream.destroy(); });
    incoming.once('error', () => { upstream.destroy(); });
    outgoing.once('close', () => { if (!outgoing.writableFinished) upstream.destroy(); });
    incoming.pipe(upstream);
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, address, resolve); });
  const endpoint = server.address();
  if (!endpoint || typeof endpoint === 'string') throw new Error('trial ingress has no address');
  const pem = await readFile(cert, 'utf8');
  const spki = createHash('sha256').update(new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
  const relay = { format: 7, origin: `https://${relayName}:${endpoint.port}`, port: endpoint.port, address, spki, ca: pem };
  const origin = `https://${address}:${endpoint.port}`;
  authority.current = { relay: new URL(relay.origin).host, loopback: new URL(origin).host };
  return { cert, origin, relay, watch: (sentinel: string) => {
    if (watch) throw new Error('trial TLS sentinel monitor already initialized');
    watch = watchSentinel(sentinel, 'TLS terminator');
  }, switchTo: (port?: number) => { planePort = port; }, close: async () => {
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); server.closeAllConnections(); });
    if (!watch) throw new Error('trial TLS sentinel monitor was not initialized');
    watch.assertClean();
  } };
};
