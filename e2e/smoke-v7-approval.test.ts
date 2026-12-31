import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { serve, type ServerType } from '@hono/node-server';
import { describe, expect, it, onTestFinished, vi } from 'vitest';

import { v7DeviceTimeoutMs } from '#core/contract/v7-approval.ts';
import { encodeV7ExecutorRelayConfig } from '#core/contract/v7-relay.ts';

import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';
import { runV7ScheduledPass } from '../apps/executor/src/mailbox-effect.ts';
import { startV7TrialTls } from '../scripts/v7-trial-runtime.ts';
import { smokeV7Approval, smokeV7MailboxCredentials } from '../scripts/smoke-v7-approval.ts';
import { makeV7Fixture, repoRoot, runV7Process } from '../scripts/v7-fixture.ts';
import { assertV7CustodyFiles, assertV7CredentialAbsent } from '../scripts/v7-smoke-custody.ts';

const withDirectory = async (run: (directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-approval-smoke-test-'));
  try { await run(directory); } finally { await rm(directory, { recursive: true, force: true }); }
};

const stoppedTools = (at: number) => {
  const freeze = `data:text/javascript,Date.now=()=>${at}`;
  const runTool = (entry: string) => (...args: string[]) =>
    runV7Process(process.execPath, ['--import', freeze, join(repoRoot, entry), ...args], { timeout: v7DeviceTimeoutMs });
  return { ownerTool: runTool('apps/owner/src/main.ts'), v7DeviceTool: runTool('apps/executor/src/main.ts') };
};

const withStoppedClock = <T>(run: (tools: ReturnType<typeof stoppedTools>) => Promise<T>) => {
  const at = Date.now();
  const now = vi.spyOn(Date, 'now').mockReturnValue(at);
  const installed = Date.now;
  onTestFinished(() => {
    if (Date.now === installed) now.mockRestore();
  });
  return run(stoppedTools(at));
};

const listen = async (fetch: Parameters<typeof serve>[0]['fetch']) => {
  let server: ServerType | undefined;
  const port = await new Promise<number>((resolve, reject) => {
    server = serve({ fetch, hostname: '127.0.0.1', port: 0 }, (info) => { resolve(info.port); });
    server.once('error', reject);
  });
  return { port, close: () => new Promise<void>((resolve, reject) => {
    server?.close((error) => { if (error) reject(error); else resolve(); });
  }) };
};

describe('v7 approval smoke controls', () => {
  it('serves an authenticated executor POLL through the rehearsal TLS front', () => withStoppedClock((tools) => withDirectory(async (directory) => {
    const fixture = await makeV7Fixture(directory, tools);
    const auth = smokeV7MailboxCredentials();
    const tls = await startV7TrialTls(directory);
    tls.watch(fixture.sentinel);
    try {
      const env = parseV7RelayEnv({ ...fixture.configuration, ...auth.settings, ZTAB_V7_ORIGIN: tls.relay.origin, ZTAB_V7_DATA: directory });
      if (!env.success) throw new Error('Invalid v7 rehearsal environment');
      const relay = buildV7Relay(env.data, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) }, { accepts: () => false }, vi.fn());
      const mounted = await listen(relay.fetch);
      tls.switchTo(mounted.port);
      const printed = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
      try {
        const config = join(directory, 'executor-relay.json');
        await writeFile(config, encodeV7ExecutorRelayConfig({ format: 7, relay: tls.relay, token: auth.executor }), { mode: 0o600 });
        expect(await runV7ScheduledPass([config, fixture.executor])).toBe(0);
        expect(printed.mock.calls).toContainEqual(['deliveries=0\n']);
        const ca = await readFile(tls.cert);
        const status = (host: string) => new Promise<number | undefined>((resolve, reject) => {
          const outbound = request(`${tls.origin}/v7/health`, { ca, servername: new URL(tls.relay.origin).hostname, headers: { host } }, (response) => {
            response.resume();
            resolve(response.statusCode);
          });
          outbound.once('error', reject);
          outbound.end();
        });
        expect(await status(new URL(tls.origin).host)).toBe(200);
        expect(await status('wrong.invalid')).toBe(404);
      } finally {
        printed.mockRestore();
        relay.closeMailbox();
        await mounted.close();
      }
    } finally { await tls.close(); }
  })), 30_000);

  it('rejects credentials in nested agent files or console output without disclosing them', () => withDirectory(async (directory) => {
    const sentinel = `synthetic-v7-${randomBytes(24).toString('hex')}`;
    const nested = join(directory, 'spool');
    await mkdir(nested);
    const expected = 'V7 credential reached a forbidden smoke surface';
    const sample = join(nested, 'approval-input.json');
    await writeFile(sample, JSON.stringify({ purpose: 'independent target marker' }));
    await expect(assertV7CustodyFiles(directory, sentinel)).resolves.toBeUndefined();
    await writeFile(sample, JSON.stringify({ purpose: sentinel }));
    await expect(assertV7CustodyFiles(directory, sentinel)).rejects.toMatchObject({ message: expected });
    expect(() => { assertV7CredentialAbsent(`command output: ${sentinel}`, sentinel); }).toThrow(expected);
  }));

  it('requires an exact authorized GET and a separate named TLS attempt with no HTTP request', () => withStoppedClock((tools) => withDirectory(async (directory) => {
    const intended = await makeV7Fixture(directory, tools);
    const second = join(directory, 'second');
    await mkdir(second, { mode: 0o700 });
    const mismatched = await makeV7Fixture(second, tools);
    const auth = smokeV7MailboxCredentials();
    const authority = 'approval-smoke.invalid';
    const env = parseV7RelayEnv({ ...intended.configuration, ...auth.settings, ZTAB_V7_ORIGIN: `https://${authority}`, ZTAB_V7_DATA: directory });
    if (!env.success) throw new Error('Invalid v7 smoke environment');
    const relay = buildV7Relay(env.data, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) }, { accepts: () => false }, vi.fn());
    try {
      const mounted = await listen(relay.fetch);
      try {
        await tools.v7DeviceTool('pin-static', intended.executor, intended.archive, intended.id);
        expect(await smokeV7Approval(mounted.port, authority, intended, mismatched, auth, tools)).toEqual({
          intendedRequests: 1, mismatchedTlsAttempts: 1, mismatchedHttpRequests: 0,
        });
      } finally {
        await mounted.close();
      }
    } finally {
      relay.closeMailbox();
    }
  })), 60_000);
});
