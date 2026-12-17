import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { runV7Process } from './v7-fixture.ts';
import { monitorV7TrialProcess, startV7TrialPlane, startV7TrialTls } from './v7-trial-runtime.ts';

const sentinel = 'synthetic-v7-trial-sentinel';
const withRoot = async (execute: (root: string) => Promise<void>) => {
  const root = await mkdtemp(join(tmpdir(), 'trial-runtime-'));
  try { await execute(root); } finally { await rm(root, { force: true, recursive: true }); }
};

describe('v7 trial relay controls', () => {
  it('refuses to start if any required custody control is missing or exposed by the volume mount', async () => withRoot(async (root) => {
    const volume = join(root, 'volume');
    await mkdir(volume);
    const outside = ['input', 'owner', 'provider-key', 'observed'].map((name) => join(root, name));
    const exposed = join(volume, 'copied-owner');
    await Promise.all([...outside.slice(0, 3), exposed].map((path) => writeFile(path, 'synthetic')));
    await expect(startV7TrialPlane({}, volume, outside, sentinel)).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(startV7TrialPlane({}, volume, [...outside.slice(0, 3), exposed], sentinel)).rejects.toThrow('within the relay volume');
  }));

  it.each(['stdout', 'stderr'])('invalidates an early split sentinel on %s after over 64 KiB of benign output', async (stream) => {
    const script = `const out = process[process.argv[1]];
      out.write(process.argv[2].slice(0, 10));
      setTimeout(() => { out.write(process.argv[2].slice(10)); out.write('x'.repeat(131072)); }, 80);`;
    const child = spawn(process.execPath, ['-e', script, stream, sentinel]);
    const monitor = monitorV7TrialProcess(child, sentinel);
    await expect(monitor.close()).rejects.toThrow(/^trial sentinel detected on relay process output$/u);
  });

  it('never concatenates sentinel fragments across stdout and stderr', async () => {
    const script = `process.stdout.write(process.argv[1].slice(0, 10)); process.stderr.write(process.argv[1].slice(10));`;
    const child = spawn(process.execPath, ['-e', script, sentinel]);
    await expect(monitorV7TrialProcess(child, sentinel).close()).resolves.toBeUndefined();
  });

  it.each(['query', 'request-header', 'request-body', 'response-header', 'response-body'])('invalidates %s at the TLS hop from an external client', async (surface) => withRoot(async (root) => {
    let handled = 0;
    const relay = createServer((incoming, response) => {
      incoming.resume();
      incoming.on('end', () => {
        handled++;
        if (surface === 'response-header') response.setHeader('X-Synthetic', sentinel);
        if (surface === 'response-body') {
          response.write(sentinel.slice(0, 10));
          setTimeout(() => { response.end(sentinel.slice(10)); }, 50);
        } else response.end('neutral');
      });
    });
    await new Promise<void>((resolve) => relay.listen(0, '127.0.0.1', resolve));
    try {
      const address = relay.address();
      if (!address || typeof address === 'string') throw new Error('test relay not listening');
      const tls = await startV7TrialTls(root);
      tls.watch(sentinel);
      tls.switchTo(address.port);
      const external = `const { request } = require('node:https');
        const [origin, sentinel, where] = process.argv.slice(1);
        const req = request(origin + (where === 'query' ? '/?probe=' + sentinel : '/'),
          { method: 'POST', headers: where === 'request-header' ? { 'X-Synthetic': sentinel } : {} }, (res) => {
            let normal = ''; res.setEncoding('utf8'); res.on('data', chunk => normal += chunk);
            res.on('end', () => process.stdout.write(where.startsWith('request') || where === 'query' ? normal : String(res.statusCode)));
          });
        if (where !== 'request-body') req.end();
        else { req.write(sentinel.slice(0, 10)); setTimeout(() => req.end(sentinel.slice(10)), 80); }`;
      try {
        const { stdout } = await runV7Process(process.execPath, ['-e', external, tls.origin, sentinel, surface],
          { timeout: 5000, env: { NODE_EXTRA_CA_CERTS: tls.cert } });
        expect(stdout).toBe(surface.startsWith('response') ? '200' : 'neutral');
        expect(handled).toBe(1);
      } finally {
        await expect(tls.close()).rejects.toThrow(/^trial sentinel detected on TLS terminator$/u);
      }
    } finally { relay.closeAllConnections(); await new Promise<void>((resolve) => { relay.close(() => { resolve(); }); }); }
  }));
});
