import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';

import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { encodeV7ExecutorRelayConfig, v7HealthSchema, v7RelayPeerSchema } from '#core/contract/v7-relay.ts';
import { v7FixturePeerSchema } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';

import { checkV7TrialApproval, smokeV7MailboxCredentials } from './smoke-v7-approval.ts';
import { makeV7Fixture, repoRoot, runV7Process } from './v7-fixture.ts';
import { provisionV7FixturePeer } from './v7-fixture-provider.ts';
import { assertV7CustodyFiles, assertV7CredentialAbsent } from './v7-smoke-custody.ts';
import { v7TrialConfig, v7TrialHost, v7TrialHostExcluding } from './v7-trial-manifest.ts';
import { startV7TrialPlane, startV7TrialTls } from './v7-trial-runtime.ts';

const seatTool = (directory: string, name: string, ca?: string) => (...args: string[]) => runV7Process(process.execPath,
  ['--tls-min-v1.3', join(directory, `ztab-v7-${name}.mjs`), ...args], { timeout: 20_000, env: ca ? { NODE_EXTRA_CA_CERTS: ca } : {} });
const save = (file: string, value: unknown) => writeFile(file, v7CanonicalBytes(value), { mode: 0o600, flag: 'wx' });
const setup = async (directory: string, seat: string, origin: string, relay: unknown) => {
  const ownerTool = seatTool(seat, 'owner');
  const v7DeviceTool = seatTool(seat, 'device');
  const fixture = await makeV7Fixture(directory, { ownerTool, v7DeviceTool });
  const credentials = smokeV7MailboxCredentials();
  const configFile = (role: 'agent' | 'owner' | 'executor') => join(fixture[role], 'mailbox.json');
  for (const role of ['agent', 'owner'] as const) await save(configFile(role), { format: 7, origin, token: credentials[role] });
  await writeFile(configFile('executor'), encodeV7ExecutorRelayConfig({ format: 7, relay, token: credentials.executor }), { mode: 0o600, flag: 'wx' });
  const writer = join(fixture.owner, 'relay-writer.json');
  const reader = join(fixture.executor, 'relay-reader.json');
  await save(writer, { format: 7, origin, token: fixture.tokens.writer, scope: 'writer' });
  await save(reader, { format: 7, origin, token: fixture.tokens.reader, scope: 'reader' });
  return { fixture, credentials, configFile, writer, reader, ownerTool, v7DeviceTool,
    publicSettings: { ...fixture.configuration, ...credentials.settings } };
};

const startProvider = async (directory: string, seed: string) => {
  await mkdir(directory, { mode: 0o700 });
  const child = spawn(process.execPath, [join(repoRoot, 'scripts/v7-trial-provider.ts'), directory, seed],
    { env: { PATH: process.env.PATH }, stdio: ['ignore', 'pipe', 'ignore'] });
  child.stdout.resume();
  const closed = new Promise<number | null>((res) => {
    child.once('error', () => { res(1); });
    child.once('close', res);
  });
  const stop = async () => {
    child.kill();
    assert.equal(await closed, 0);
  };
  try {
    for (let attempt = 0; attempt < 100; attempt++) {
      const peer = await readFile(join(directory, 'peer.json'), 'utf8').catch(() => undefined);
      if (peer) return { peer: v7FixturePeerSchema.parse(JSON.parse(peer)), stop, observed: async () => (await readFile(join(directory, 'observed'), 'utf8')).trim() };
      if (child.exitCode !== null) break;
      await delay(50);
    }
    throw new Error('provider did not start');
  } catch (error) {
    await stop().catch(() => undefined);
    throw error;
  }
};

const rehearsal = async (root: string) => {
  const seat = join(root, 'installed');
  process.stdout.write((await runV7Process('pnpm', ['run', 'build:v7-seat', '--out-dir', seat], { cwd: repoRoot, timeout: 75_000 })).stdout);
  const tls = await startV7TrialTls(root);
  const originalCAs = getCACertificates('default');
  setDefaultCACertificates([...originalCAs, await readFile(tls.cert, 'utf8')]);
  try {
    const { fixture, credentials, configFile, writer, reader, ownerTool, v7DeviceTool, publicSettings } = await setup(root, seat, tls.origin, tls.relay);
    tls.watch(fixture.sentinel);
    const transfer = seatTool(seat, 'transfer', tls.cert);
    const executorStep = seatTool(seat, 'executor-step', tls.cert);
    const providerDir = join(root, 'provider');
    const provider = await startProvider(providerDir, join(fixture.owner, 'input'));
    const target = join(root, 'restored-executor');
    const fenced = join(root, 'fenced-executor');
    const archived = join(root, 'executor-archive.json');
    let activeExecutor = fixture.executor;
    let activeReader = reader;
    let pollingConfig = configFile('executor');
    const forbidden = [join(fixture.owner, 'input'), join(fixture.owner, 'owner.json'),
      join(providerDir, 'ca', 'intended.key'), join(providerDir, 'observed'), join(root, 'relay-tls.key')];
    try {
      const expectRoute = async (path: string, status: number) => {
        const response = await fetch(`${tls.origin}${path}`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
        assert.equal(response.status, status);
        assertV7CredentialAbsent(await response.clone().text(), fixture.sentinel);
        return response;
      };
      const onPlane = async (data: string, check: () => Promise<void>) => {
        const seatFiles = [join(activeExecutor, 'seat-state.json')];
        if (activeExecutor === target) seatFiles.push(join(fenced, 'seat-state.json'), archived);
        const plane = await startV7TrialPlane({ ...publicSettings, ZTAB_V7_ORIGIN: tls.relay.origin, ZTAB_V7_LISTEN_PORT: '0' },
          data, [...forbidden, ...seatFiles], fixture.sentinel);
        tls.switchTo(plane.port);
        try {
          v7HealthSchema.parse(await (await expectRoute('/v7/health', 200)).json());
          for (const path of ['/ztab/v7/health', '/ztab', '/sign', '/owner', '/cli']) await expectRoute(path, 404);
          await check();
        } finally { tls.switchTo(); await plane.stop(); }
        await assertV7CustodyFiles(data, fixture.sentinel);
      };
      const get = async (name: string) => {
        const archive = join(activeExecutor, name);
        await transfer('get', activeReader, fixture.id, archive);
        assert.deepEqual(await readFile(archive), await readFile(fixture.archive));
        return archive;
      };
      const volume = join(root, 'volume');
      await mkdir(volume, { mode: 0o700 });
      const exit = (code: number) => (error: unknown) => z.object({ code: z.literal(code) }).safeParse(error).success;
      await onPlane(volume, async () => {
        await assert.rejects(transfer('get', reader, fixture.id, join(fixture.executor, 'premature.json')), exit(EXIT_CODE_BY_ERROR_CODE.not_found));
        await assert.rejects(transfer('put', reader, fixture.archive), exit(EXIT_CODE_BY_ERROR_CODE.validation));
        await assert.rejects(transfer('get', writer, fixture.id, join(fixture.executor, 'wrong-role.json')), exit(EXIT_CODE_BY_ERROR_CODE.validation));
        await transfer('put', writer, fixture.archive);
        await get('read-before-restart.json');
      });
      process.stdout.write('V7_TRIAL_CLEAN_INSTALL=PASS\n');
      await onPlane(volume, async () => {
        const ciphertext = await get('read-after-restart.json');
        await v7DeviceTool('pin-static', fixture.executor, ciphertext, fixture.id);
        await provisionV7FixturePeer(fixture.executor, provider.peer);
        const step = async () => {
          const { stdout } = await executorStep(pollingConfig, activeExecutor);
          return z.coerce.number().int().min(0).parse(/^deliveries=(\d+)\n$/u.exec(stdout)?.[1]);
        };
        const context = { origin: tls.origin, request: fetch, ownerTool, v7DeviceTool, relay: tls.relay, step };
        await checkV7TrialApproval(fixture, credentials, 'denied', { ...context, stage: 'denied' });
        assert.equal(await provider.observed(), 'PROVIDER_READS=0 PROVIDER_UNEXPECTED=0');
        process.stdout.write('V7_TRIAL_DENIAL=PASS\n');
        const { stdout } = await v7DeviceTool('checkpoint', fixture.executor);
        const pin = v7DigestSchema.parse(/^checkpoint=(\S+)\n$/u.exec(stdout)?.[1]);
        assert.equal((await v7DeviceTool('backup', fixture.executor, archived, pin)).stdout.trim(), 'backup=verified');
        assertV7CredentialAbsent(await readFile(archived), fixture.sentinel);
        const attempt = { pin, target };
        await rename(fixture.executor, fenced);
        assert.equal((await v7DeviceTool('verify-backup', archived, attempt.pin)).stdout.trim(), 'backup=verified');
        await assert.rejects(v7DeviceTool('restore', attempt.target, archived, 'A'.repeat(43)));
        await v7DeviceTool('restore', attempt.target, archived, attempt.pin);
        activeExecutor = attempt.target;
        pollingConfig = join(fenced, 'mailbox.json');
        activeReader = join(fenced, 'relay-reader.json');
        await v7DeviceTool('pin-static', activeExecutor, fixture.archive, fixture.id);
        await provisionV7FixturePeer(activeExecutor, provider.peer);
        await ownerTool('issue', fixture.owner, 'software-fixture');
        for (const role of [activeExecutor, fixture.agent]) {
          assert.match((await v7DeviceTool('accept', role, join(fixture.owner, 'roster.json'), join(fixture.owner, 'grant.json'))).stdout, /^epoch=2 checkpoint=/u);
        }
        await checkV7TrialApproval({ ...fixture, executor: activeExecutor }, credentials, 'ok', { ...context, stage: 'approved' });
        assert.equal(await provider.observed(), 'PROVIDER_READS=1 PROVIDER_UNEXPECTED=0');
      });
      process.stdout.write('V7_TRIAL_RESTART_RESTORE_APPROVAL=PASS\n');
      const rollback = join(root, 'replacement-volume');
      await mkdir(rollback, { mode: 0o700 });
      await copyFile(fixture.archive, join(fixture.owner, 'rollback-ciphertext.json'));
      await expectRoute('/v7/health', 503);
      await onPlane(rollback, async () => {
        await assert.rejects(transfer('get', activeReader, fixture.id, join(activeExecutor, 'replacement-empty.json')));
        await transfer('put', writer, join(fixture.owner, 'rollback-ciphertext.json'));
        await get('rollback-recovered.json');
      });
      process.stdout.write('V7_TRIAL_ROLLBACK=PASS\n');
    } finally { await provider.stop(); }
  } finally { setDefaultCACertificates(originalCAs); await tls.close(); }
  process.stdout.write('V7_LOCAL_REHEARSAL=PASS\n');
};

try {
  const args = z.union([z.tuple([]), z.tuple([z.literal('prepare'), v7TrialHost, z.string().min(1), z.string().min(1), z.string().min(1)])]).parse(process.argv.slice(2));
  if (args.length === 0) {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-rehearsal-'));
    try { await rehearsal(root); } finally { await rm(root, { force: true, recursive: true }); }
  } else {
    const [, proposedHost, destination, seat, peerFile] = args;
    const host = v7TrialHostExcluding(process.env.ZTAB_A1_HOST).parse(proposedHost);
    const relay = v7RelayPeerSchema.refine((peer) => new URL(peer.origin).hostname === host).parse(JSON.parse(await readFile(peerFile, 'utf8')));
    const directory = resolve(destination);
    await mkdir(directory, { mode: 0o700 });
    const { publicSettings } = await setup(directory, resolve(seat), `https://${host}`, relay);
    await save(join(directory, 'public-plane.json'), v7TrialConfig.parse({ format: 7, host, ...publicSettings }));
    process.stdout.write('V7_TRIAL_PREPARE=PASS\n');
  }
} catch (error) {
  const detail = error instanceof Error ? error.stack?.split('\n').slice(1).filter((line) => /\/scripts\/(?:rehearse-v7|smoke-v7-approval)\.ts:\d+/u.test(line)).join('\n') : '';
  process.stderr.write(`rehearse:v7: refused\n${detail ?? ''}\n`);
  process.exitCode = 1;
}
