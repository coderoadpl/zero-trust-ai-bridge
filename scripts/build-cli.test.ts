import type { ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocketServer } from 'ws';
import { z } from 'zod';

import { CLI_BUNDLE_FILE, CLI_BUNDLE_MANIFEST_FILE, cliBundleManifestSchema, healthOutputSchema } from '#core/contract/index.js';

import { bootServer, ephemeralPort, killServer, run, runCliBundle } from './server-harness.js';

const commit = 'ab'.repeat(20);
const masterKey = Buffer.from('planted-master-key-US079-0123456').toString('base64');
const plantedServerEnv = {
  DATABASE_URL: 'postgres://ztab:planted-db-password-US079-4f2a@db.invalid:5432/ztab',
  GOOGLE_CLIENT_ID: 'planted-client-id-US079-91c3.apps.googleusercontent.com',
  GOOGLE_CLIENT_SECRET: 'planted-client-secret-US079-7d1e0b',
} as const;

const plantedValues = (setupCode: string): readonly string[] => [
  masterKey,
  Buffer.from(masterKey, 'base64').toString('utf8'),
  plantedServerEnv.DATABASE_URL,
  'planted-db-password-US079-4f2a',
  plantedServerEnv.GOOGLE_CLIENT_ID,
  plantedServerEnv.GOOGLE_CLIENT_SECRET,
  setupCode,
];

const envelopeSchema = z.object({ ok: z.literal(true), actor: z.string(), data: healthOutputSchema });

let workDir = '';
let server: ChildProcess | null = null;
let baseUrl = '';
let setupCode = '';

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

const ancestorsOf = (dir: string): string[] => (dirname(dir) === dir ? [dir] : [dir, ...ancestorsOf(dirname(dir))]);

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'ztab-cli-bundle-'));
  const cliDir = join(workDir, 'cli');
  const built = await run(['scripts/build-cli.ts', '--out-dir', cliDir], { APP_COMMIT_SHA: commit, ZTAB_MASTER_KEY: masterKey, ...plantedServerEnv });
  if (built.code !== 0) throw new Error(`build:cli failed\n${built.stdout}${built.stderr}`);
  const dataDir = join(workDir, 'data');
  const webDistDir = join(workDir, 'web');
  await mkdir(webDistDir);
  await writeFile(join(webDistDir, 'index.html'), '<!doctype html><title>zero-trust-ai-bridge</title>\n');
  const migrated = await run(['adapters/db/migrate.ts'], { ZTAB_DB_PATH: dataDir, ZTAB_MASTER_KEY: masterKey });
  if (migrated.code !== 0) throw new Error(`migrate failed\n${migrated.stdout}${migrated.stderr}`);
  const port = await ephemeralPort();
  server = await bootServer({ port, dataDir, webDistDir, masterKey, cliDistDir: cliDir, extraEnv: { APP_COMMIT_SHA: commit, ...plantedServerEnv } });
  baseUrl = `http://127.0.0.1:${String(port)}`;
  setupCode = (await readFile(join(dataDir, 'owner-setup-code'), 'utf8')).trim();
}, 180_000);

afterAll(async () => {
  if (server !== null) await killServer(server);
  await rm(workDir, { recursive: true, force: true });
});

describe('pnpm run build:cli', () => {
  it('writes an executable bundle and a manifest naming the commit and the bundle digest', async () => {
    const cliDir = join(workDir, 'cli');
    const body = await readFile(join(cliDir, CLI_BUNDLE_FILE));
    const manifest = cliBundleManifestSchema.parse(JSON.parse(await readFile(join(cliDir, CLI_BUNDLE_MANIFEST_FILE), 'utf8')));
    expect(manifest).toEqual({ commit, sha256: sha256(body) });
    expect(body.toString('utf8').split('\n', 1)[0]).toBe('#!/usr/bin/env node');
    expect((await stat(join(cliDir, CLI_BUNDLE_FILE))).mode & 0o111).toBe(0o111);
  });

  it('is served by the instance of its commit and runs ztab --json health alone, with no node_modules', async () => {
    const response = await fetch(`${baseUrl}/api/cli/bundle`);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe('text/javascript; charset=utf-8');
    const served = new Uint8Array(await response.arrayBuffer());
    expect(sha256(served)).toBe(sha256(await readFile(join(workDir, 'cli', CLI_BUNDLE_FILE))));

    const deviceDir = join(workDir, 'device', 'bin');
    await mkdir(deviceDir, { recursive: true });
    const installed = join(deviceDir, CLI_BUNDLE_FILE);
    await writeFile(installed, served, { mode: 0o755 });
    expect(ancestorsOf(deviceDir).filter((dir) => existsSync(join(dir, 'node_modules')))).toEqual([]);
    expect(Number(process.versions.node.split('.')[0])).toBeGreaterThanOrEqual(24);

    const health = await runCliBundle(installed, ['--json', '--server', baseUrl, 'health'], {});
    expect(health.code, health.stderr).toBe(0);
    const envelope = envelopeSchema.parse(JSON.parse(health.stdout));
    expect(envelope.data).toMatchObject({ database: 'up', sha: commit });
    const manifest = await fetch(`${baseUrl}/api/cli/manifest`);
    expect(manifest.status).toBe(200);
    expect(z.object({ ok: z.literal(true), data: cliBundleManifestSchema }).parse(await manifest.json()).data).toEqual({ commit, sha256: sha256(served) });
  }, 60_000);

  it('runs from a copy that has only the bundle beside it', async () => {
    const lonely = join(workDir, 'lonely');
    await mkdir(lonely);
    await copyFile(join(workDir, 'cli', CLI_BUNDLE_FILE), join(lonely, CLI_BUNDLE_FILE));
    const version = await runCliBundle(join(lonely, CLI_BUNDLE_FILE), ['--version'], {});
    expect([version.code, version.stdout.trim()]).toEqual([0, z.object({ version: z.string() }).parse(JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))).version]);
  }, 60_000);

  it('round-trips a long masked WebSocket command from the standalone bundle', async () => {
    const data = [{
      pool: 'apis', name: 'ha', approvalPolicy: 'auto',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'ha.example.test', scheme: 'https' }],
      websocketTargets: [{ origin: 'wss://ha.example.test', path: '/api/websocket' }],
    }];
    const http = createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
    });
    const websocket = new WebSocketServer({ server: http });
    websocket.on('connection', (ws) => {
      ws.send('{"type":"auth_required","ha_version":"2026.12.0"}');
      ws.once('message', () => {
        ws.send('{"type":"auth_ok","ha_version":"2026.12.0"}');
        ws.once('message', (raw) => {
          if (!Buffer.isBuffer(raw)) { ws.close(1003); return; }
          ws.send(JSON.stringify({ id: 1, type: 'result', success: true, result: raw.toString('utf8') }));
        });
      });
    });
    http.listen(0, '127.0.0.1');
    await once(http, 'listening');
    try {
      const address = http.address();
      if (address === null || typeof address === 'string') throw new Error('Expected TCP address');
      const message = JSON.stringify({ id: 1, type: 'get_states', padding: 'x'.repeat(256) });
      const result = await runCliBundle(join(workDir, 'cli', CLI_BUNDLE_FILE), [
        '--json', '--server', `http://127.0.0.1:${String(address.port)}`,
        'ws', 'send', '--secret', 'apis/ha', '--message', message, '--timeout', '5',
      ], {});
      expect(result.code, result.stderr || result.stdout).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ id: 1, type: 'result', success: true, result: message });
    } finally {
      for (const ws of websocket.clients) ws.terminate();
      await new Promise<void>((resolve) => { websocket.close(() => { resolve(); }); });
      await new Promise<void>((resolve) => { http.close(() => { resolve(); }); });
    }
  }, 30_000);

  it('holds none of the server env values, neither on disk nor as served', async () => {
    const onDisk = (await readFile(join(workDir, 'cli', CLI_BUNDLE_FILE))).toString('utf8');
    const served = await (await fetch(`${baseUrl}/api/cli/bundle`)).text();
    expect(setupCode.length).toBeGreaterThan(16);
    for (const text of [onDisk, served]) {
      expect(plantedValues(setupCode).filter((value) => text.includes(value))).toEqual([]);
    }
  });
});
