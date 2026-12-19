import { spawn } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';
import { z } from 'zod';

const launch = (entry: string, env: NodeJS.ProcessEnv, options: { cwd?: string; nodeArgs?: readonly string[] } = {}) => {
  const child = spawn(process.execPath, [...(options.nodeArgs ?? ['--import', 'tsx']), entry], { cwd: options.cwd, env: { PATH: process.env.PATH, ...env } });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk: Uint8Array) => { stdout += Buffer.from(chunk).toString('utf8'); });
  child.stderr.on('data', (chunk: Uint8Array) => { stderr += Buffer.from(chunk).toString('utf8'); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => { resolve({ code, signal, stdout, stderr }); });
  });
  return { child, done };
};

const run = (entries: [string], env: NodeJS.ProcessEnv) => launch(entries[0], env).done;
const stop = async (process: ReturnType<typeof launch>) => {
  process.child.kill('SIGTERM');
  return process.done;
};
const ephemeralPort = async () => {
  const probe = createServer();
  await new Promise<void>((resolve) => { probe.listen(0, '127.0.0.1', resolve); });
  const address = probe.address();
  await new Promise<void>((resolve) => { probe.close(() => { resolve(); }); });
  if (address === null || typeof address === 'string') throw new Error('No local port');
  return address.port;
};
const ready = async (port: number, process: ReturnType<typeof launch>, path = '/api/health/live') => {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline && process.child.exitCode === null && process.child.signalCode === null) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}${path}`, { signal: AbortSignal.timeout(1_000) });
      await response.text();
      if (response.ok) return;
    } catch {
      await delay(100);
    }
  }
  throw new Error('Fixture did not start');
};

const masterKey = Buffer.alloc(32, 117).toString('base64');
const dbPassword = 'fake-runtime-db-canary';
const migratorPassword = 'fake-migrator-db-canary';
const clientSecret = 'fake-oauth-client-secret-canary';
const clientId = 'fake-oauth-client-id-canary';
const webhook = 'fake-notification-secret-canary-32bytes';
const provider = 'fake-broker-provider-token-canary';
const caller = 'fake-broker-caller-token-canary-0123456789';
const authorization = 'fake-authorization-header-canary';
const blockedPath = 'fake-migration-error-path-canary';
const credentials = [masterKey, dbPassword, migratorPassword, clientSecret, clientId, webhook, provider, caller, authorization, blockedPath];

const assertClean = (surface: string, text: string, additional: readonly string[] = []) => {
  expect([...credentials, ...additional].filter((value) => value.length > 0 && text.includes(value)).length, surface).toBe(0);
};

it('keeps fixture credentials out of migration, startup, health, envelopes, termination and restart', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-log-canary-'));
  try {
    const dataDir = join(dir, 'data');
    const webDistDir = join(dir, 'web');
    const webhookFile = join(dir, 'webhook');
    const tokenFile = join(dir, 'provider-token');
    const callerFile = join(dir, 'caller-token');
    const catalogue = join(dir, 'catalogue.json');
    await mkdir(webDistDir);
    await writeFile(callerFile, caller, { mode: 0o600 });
    await writeFile(join(webDistDir, 'index.html'), '<!doctype html><title>ZTAB</title>');
    await writeFile(webhookFile, webhook, { mode: 0o600 });
    await writeFile(tokenFile, `${provider} invalid`, { mode: 0o600 });
    await writeFile(catalogue, JSON.stringify([{ operation: 'ha.state.list', resource: 'camera.front', parameters: {}, response: {} }]));
    const common = { ZTAB_MASTER_KEY: masterKey, DATABASE_URL: `postgres://user:${dbPassword}@127.0.0.1:1/db`,
      GOOGLE_CLIENT_ID: clientId, GOOGLE_CLIENT_SECRET: clientSecret,
      ZTAB_NOTIFY_WEBHOOK_URL: 'http://127.0.0.1:1/notify', ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: webhookFile };
    const migrationEnv = { ...common, DATABASE_URL: `postgres://migrator:${migratorPassword}@127.0.0.1:1/db` };
    const failed = await run(['adapters/db/migrate.ts'], { ...migrationEnv, ZTAB_DB_PATH: join(tokenFile, blockedPath) });
    expect(failed.code).not.toBe(0);
    assertClean('migrate failure', failed.stderr + failed.stdout);
    const pgMigration = await run(['adapters/db/migrate.ts'], { ...migrationEnv, ZTAB_DB_DRIVER: 'postgres' });
    expect(pgMigration.code).not.toBe(0);
    assertClean('Postgres migrator failure', pgMigration.stderr + pgMigration.stdout);
    const migrated = await run(['adapters/db/migrate.ts'], { ...migrationEnv, ZTAB_DB_PATH: dataDir });
    expect(migrated.code).toBe(0);
    assertClean('migrate success', migrated.stderr + migrated.stdout);
    const broker = await run(['broker/main.ts'], { BROKER_CATALOGUE_FILE: catalogue, BROKER_HA_TOKEN_FILE: tokenFile, BROKER_CALLER_TOKEN_FILE: callerFile,
      BROKER_CONNECT_PROXY: 'http://127.0.0.1:1', BROKER_HA_ORIGIN: 'https://provider.invalid' });
    expect(broker.code).not.toBe(0);
    expect(broker.stderr).toContain('Broker startup failed');
    assertClean('broker termination', broker.stderr + broker.stdout);
    const port = await ephemeralPort();
    const env = { ...common, ZTAB_PORT: String(port), ZTAB_DB_PATH: dataDir, WEB_DIST_DIR: webDistDir, ZTAB_DB_DRIVER: 'pglite',
      ZTAB_GMAIL_ADAPTER: 'fake', ZTAB_DRIVE_ADAPTER: 'fake', ZTAB_HTTP_ADAPTER: 'fake' };
    const bootFailure = await run(['apps/server/src/entry.node.ts'], { ...env, ZTAB_DB_PATH: join(tokenFile, blockedPath) });
    expect(bootFailure.code).not.toBe(0);
    expect(bootFailure.stderr).toContain('server.boot_failed');
    assertClean('server boot failure', bootFailure.stdout + bootFailure.stderr);
    const pgBoot = await run(['apps/server/src/entry.node.ts'], { ...env, ZTAB_DB_DRIVER: 'postgres' });
    expect(pgBoot.code).not.toBe(0);
    assertClean('Postgres runtime failure', pgBoot.stdout + pgBoot.stderr);
    const tokens: string[] = [];
    const first = launch('apps/server/src/entry.node.ts', env);
    try {
      await ready(port, first);
      const base = `http://127.0.0.1:${port}`;
      const setupCode = (await readFile(join(dataDir, 'owner-setup-code'), 'utf8')).trim();
      tokens.push(setupCode);
      const post = (path: string, value: unknown, token?: string) => fetch(`${base}${path}`, {
        method: 'POST', headers: { 'content-type': 'application/json', ...(token === undefined ? {} : { authorization: `Bearer ${token}` }) },
        body: JSON.stringify(value),
      });
      const init = await post('/api/owner/init', { setupCode });
      const ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
      const issued = await post('/api/credentials', { name: 'canary-device', executionMode: 'approval', grants: [] }, ownerToken);
      const deviceToken = z.object({ data: z.object({ token: z.string() }) }).parse(await issued.json()).data.token;
      const session = await post('/api/owner/sessions', { ownerToken });
      const cookie = session.headers.get('set-cookie')?.split(';')[0];
      expect(cookie).toBeTruthy();
      tokens.push(ownerToken, deviceToken, cookie ?? '', cookie?.split('=')[1] ?? '');
      for (const [path, headers] of [
        ['/api/health', { authorization: `Bearer ${deviceToken}` }],
        ['/api/credentials', { authorization: `Bearer ${authorization}` }],
        ['/api/health', { cookie: cookie ?? '' }],
      ] as const) {
        const response = await fetch(`${base}${path}`, { headers });
        assertClean(path, await response.text(), tokens);
      }
    } finally {
      const observed = await stop(first);
      assertClean('server startup and termination', observed.stdout + observed.stderr, tokens);
    }
    const restart = launch('apps/server/src/entry.node.ts', env);
    try {
      await ready(port, restart);
      assertClean('health after restart', await (await fetch(`http://127.0.0.1:${port}/api/health`)).text(), tokens);
    } finally {
      const observed = await stop(restart);
      assertClean('restart and termination', observed.stdout + observed.stderr, tokens);
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
}, 90_000);

it('keeps the loaded broker token out of health, a refused provider call, and process logs across restart', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-broker-log-canary-'));
  let connectAttempts = 0;
  const proxy = createHttpServer();
  proxy.on('connect', (_request, socket) => {
    connectAttempts += 1;
    socket.end(`HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n${provider}`);
  });
  try {
    await new Promise<void>((resolve) => { proxy.listen(0, '127.0.0.1', resolve); });
    const address = proxy.address();
    if (address === null || typeof address === 'string') throw new Error('No proxy port');
    const tokenFile = join(dir, 'provider-token');
    const callerFile = join(dir, 'caller-token');
    const catalogue = join(dir, 'catalogue.json');
    await writeFile(tokenFile, provider, { mode: 0o600 });
    await writeFile(callerFile, caller, { mode: 0o600 });
    await writeFile(catalogue, JSON.stringify([{ operation: 'ha.state.list', resource: 'camera.front', parameters: {}, response: {} }]));
    const port = await ephemeralPort();
    const base = `http://127.0.0.1:${port}`;
    const env = { BROKER_PORT: String(port), BROKER_CATALOGUE_FILE: catalogue, BROKER_HA_TOKEN_FILE: tokenFile, BROKER_CALLER_TOKEN_FILE: callerFile,
      BROKER_CONNECT_PROXY: `http://127.0.0.1:${address.port}`, BROKER_HA_ORIGIN: 'https://provider.invalid' };
    for (const phase of ['startup', 'restart']) {
      const broker = launch('broker/main.ts', env);
      try {
        await ready(port, broker, '/health');
        const health = await fetch(`${base}/health`, { signal: AbortSignal.timeout(1_000) });
        expect(health.status).toBe(200);
        assertClean(`broker ${phase} health`, await health.text());
        const refused = await fetch(`${base}/call`, {
          method: 'POST', signal: AbortSignal.timeout(10_000), headers: { authorization: `Bearer ${provider}` },
          body: JSON.stringify({ operation: 'ha.state.list', parameters: {} }),
        });
        expect(refused.status).toBe(401);
        assertClean(`broker ${phase} refused caller`, await refused.text());
        const call = await fetch(`${base}/call`, {
          method: 'POST', signal: AbortSignal.timeout(10_000), headers: { authorization: `Bearer ${caller}` },
          body: JSON.stringify({ operation: 'ha.state.list', parameters: {} }),
        });
        expect(call.status).toBe(502);
        assertClean(`broker ${phase} call`, await call.text());
      } finally {
        const observed = await stop(broker);
        assertClean(`broker ${phase} stdout and termination`, observed.stdout);
        assertClean(`broker ${phase} stderr and termination`, observed.stderr);
        expect(observed.signal).toBe('SIGTERM');
      }
    }
    expect(connectAttempts).toBe(2);
    for (const [label, startup] of [
      ['missing caller token', { ...env, BROKER_CALLER_TOKEN_FILE: join(dir, 'absent') }],
      ['unset caller token', { ...env, BROKER_CALLER_TOKEN_FILE: undefined }],
      ['caller token equal to the provider token', { ...env, BROKER_CALLER_TOKEN_FILE: tokenFile }],
    ] as const) {
      const refused = await run(['broker/main.ts'], startup);
      expect(refused.code, label).not.toBe(0);
      expect(refused.stderr, label).toContain('Broker startup failed');
      assertClean(`broker ${label}`, refused.stdout + refused.stderr);
    }
    await writeFile(callerFile, 'short-caller-token', { mode: 0o600 });
    const short = await run(['broker/main.ts'], env);
    expect(short.code).not.toBe(0);
    expect(short.stderr).toContain('Broker startup failed');
  } finally {
    await Promise.all([rm(dir, { recursive: true, force: true }), new Promise<void>((resolve) => { proxy.close(() => { resolve(); }); })]);
  }
}, 30_000);

it('starts the broker image files on plain Node without a package manifest', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-broker-plain-node-'));
  try {
    await Promise.all(['main.ts', 'server.ts', 'connect.ts'].map((name) =>
      copyFile(new URL(`../../../broker/${name}`, import.meta.url), join(dir, name))));
    const port = await ephemeralPort();
    const commit = 'a'.repeat(40);
    await writeFile(join(dir, 'caller-token'), caller, { mode: 0o600 });
    const broker = launch('main.ts', { BROKER_PORT: String(port), APP_COMMIT_SHA: commit, BROKER_CALLER_TOKEN_FILE: join(dir, 'caller-token') }, { cwd: dir, nodeArgs: [] });
    try {
      await ready(port, broker, '/health');
      const response = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(1_000) });
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toEqual({ commit });
    } finally {
      expect((await stop(broker)).stderr).toBe('');
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, 40_000);
