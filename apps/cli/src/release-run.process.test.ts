import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { testProcesses } from './test-processes.js';

const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));
const cliEntry = fileURLToPath(new URL('./main.ts', import.meta.url));
const releaseId = '00000000-0000-4000-8000-000000000081';
const planted = 'ztab-planted-process-value-9b2e61f0c4a8';

const recorderSource = `#!${process.execPath}
const fs = require('node:fs');
const recordFile = process.env.REC_FILE;
fs.appendFileSync(recordFile + '.pids', String(process.pid) + '\\n');
const valuePath = process.env.VALUE_FILE;
const record = { pid: process.pid, signals: [], valuePath, content: fs.readFileSync(valuePath, 'utf8'), bridgeVariables: Object.keys(process.env).filter((name) => name.startsWith('ZTAB_TOKEN') || name === 'ZTAB_OWNER_TOKEN_FILE') };
const save = () => { fs.writeFileSync(recordFile + '.tmp', JSON.stringify(record)); fs.renameSync(recordFile + '.tmp', recordFile); };
process.on('SIGINT', () => { record.signals.push('SIGINT'); save(); });
save();
setInterval(() => {}, 1000);
`;

const recordSchema = z.object({ pid: z.number().int().positive(), signals: z.string().array(), valuePath: z.string(), content: z.string(), bridgeVariables: z.string().array() });

const release = (status: string) => ({
  id: releaseId,
  credential: { id: '00000000-0000-4000-8000-000000000071', name: 'node-exec' },
  profile: { id: '00000000-0000-4000-8000-000000000061', name: 'rec' },
  secret: { id: '00000000-0000-4000-8000-000000000041', pool: 'fleet-test', name: 'github-agent' },
  profileConfigVersion: 1,
  status,
  clientRef: null,
  claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' },
  peer: '127.0.0.1',
  bindingHash: 'b'.repeat(64),
  decidedBy: status === 'pending' ? null : 'owner',
  openedLease: false,
  createdAt: '2026-11-20T08:00:00.000Z',
  decidedAt: null,
  collectableUntil: null,
  collectedAt: null,
  expiresAt: null,
  secretVersion: status === 'collected' ? 3 : null,
  refusal: null,
  report: null,
});

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await testProcesses.close();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const fakeBridge = async (executable: string, requestStatus: 'pending' | 'approved') => {
  const seen: string[] = [];
  const profile = {
    id: '00000000-0000-4000-8000-000000000061',
    name: 'rec',
    description: '',
    secret: { pool: 'fleet-test', name: 'github-agent' },
    target: { kind: 'file', pathEnv: 'VALUE_FILE' },
    command: { executable, sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null },
    grantMode: 'approval',
    leaseUntil: null,
  };
  const routes: Readonly<Record<string, unknown>> = {
    'GET /api/registry/releases': [profile],
    'POST /api/releases': release(requestStatus),
    [`GET /api/releases/${releaseId}`]: {
      release: release('pending'),
      profile: { description: '', target: profile.target, command: profile.command, configVersion: 1, deletedAt: null },
      secret: { releaseMode: 'approval', currentVersion: 3, revoked: false },
      grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
      effectiveMode: 'approval',
      leaseWouldOpen: null,
      bindingCurrent: true,
    },
    [`POST /api/releases/${releaseId}/cancel`]: release('cancelled'),
    [`POST /api/releases/${releaseId}/collect`]: {
      release: release('collected'),
      profile,
      secret: { pool: 'fleet-test', name: 'github-agent', version: 3 },
      value: { kind: 'token', value: planted },
      leaseUntil: null,
    },
    [`POST /api/releases/${releaseId}/report`]: release('collected'),
  };
  const server: Server = createServer((request: IncomingMessage, response: ServerResponse) => {
    const key = `${request.method ?? 'GET'} ${request.url ?? '/'}`;
    seen.push(key);
    request.resume();
    request.on('end', () => {
      const data = routes[key];
      response.writeHead(data === undefined ? 404 : 200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(data === undefined ? { ok: false, error: { code: 'not_found', message: key } } : { ok: true, data }));
    });
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  cleanups.push(
    () =>
      new Promise((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  );
  const address = server.address();
  return { seen, url: `http://127.0.0.1:${String(typeof address === 'object' && address !== null ? address.port : 0)}` };
};

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

const until = async (check: () => boolean, label: string): Promise<void> => {
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    if (check()) return;
    await sleep(10);
  }
  throw new Error(`never happened: ${label}`);
};

const startCli = async (requestStatus: 'pending' | 'approved') => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-release-process-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const recorder = join(dir, 'recorder');
  await writeFile(recorder, recorderSource, { mode: 0o755 });
  const tokenFile = join(dir, 'agent-token');
  await writeFile(tokenFile, 'ztab_agent_token\n', { mode: 0o600 });
  const runtime = join(dir, 'runtime');
  await mkdir(runtime, { mode: 0o700 });
  const bridge = await fakeBridge(recorder, requestStatus);
  testProcesses.recordPidFile(join(dir, 'record.json.pids'));
  const child = testProcesses.track(spawn(process.execPath, ['--import', 'tsx', cliEntry, '--json', 'release', 'run', 'rec'], {
    cwd: repoRoot,
    env: { ...process.env, ZTAB_SERVER: bridge.url, ZTAB_TOKEN_FILE: tokenFile, ZTAB_TOKEN: 'ztab_shadowed', ZTAB_OWNER_TOKEN_FILE: join(dir, 'owner'), REC_FILE: join(dir, 'record.json'), XDG_RUNTIME_DIR: runtime },
    stdio: ['ignore', 'pipe', 'pipe'],
  }));
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk: Buffer) => {
    stdout += chunk.toString('utf8');
  });
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8');
  });
  const exited = new Promise<number | null>((resolve) => {
    child.once('exit', (code) => {
      resolve(code);
    });
  });
  const signal = (name: NodeJS.Signals): void => {
    child.kill(name);
  };
  return { bridge, dir, runtime, recordFile: join(dir, 'record.json'), signal, exited, output: () => ({ stdout, stderr }) };
};

describe.sequential('real recorder cleanup after a failed assertion', () => {
  let interruptedPid = 0;

  it('starts a nested recorder before an assertion throws', async () => {
    await expect((async () => {
      const cli = await startCli('approved');
      await until(() => existsSync(cli.recordFile), 'the child started');
      interruptedPid = recordSchema.parse(JSON.parse(readFileSync(cli.recordFile, 'utf8'))).pid;
      throw new Error('Injected assertion failure');
    })()).rejects.toThrow('Injected assertion failure');
  }, 30_000);

  it('finds no nested recorder PID after the previous afterEach', async () => {
    try {
      expect(interruptedPid).toBeGreaterThan(0);
      expect(() => process.kill(interruptedPid, 0)).toThrow();
    } finally {
      await testProcesses.stopPid(interruptedPid);
    }
  });
});

describe('test process teardown', () => {
  it('reaps a pipe-inheriting grandchild whose PID is registered after its parent exits', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-late-recorder-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'recorder.pids');
    testProcesses.recordPidFile(pidFile);
    const grandchildSource = `const fs = require('node:fs'); setTimeout(() => fs.appendFileSync(${JSON.stringify(pidFile)}, String(process.pid) + '\\n'), 1500); setInterval(() => {}, 1000);`;
    const parentSource = `const { spawn } = require('node:child_process'); const child = spawn(process.execPath, ['-e', ${JSON.stringify(grandchildSource)}], { stdio: 'inherit' }); console.log(child.pid); setInterval(() => {}, 1000);`;
    const parent = testProcesses.track(spawn(process.execPath, ['-e', parentSource], { stdio: ['ignore', 'pipe', 'pipe'] }));
    let stdout = '';
    parent.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
    await until(() => stdout.trim() !== '', 'the grandchild was spawned');
    const grandchildPid = z.coerce.number().int().positive().parse(stdout.trim());
    const closed = testProcesses.close();
    try {
      expect(await Promise.race([closed.then(() => true), sleep(3000).then(() => false)])).toBe(true);
      expect(() => process.kill(grandchildPid, 0)).toThrow();
    } finally {
      await testProcesses.stopPid(grandchildPid);
      await closed;
    }
  });
});

describe('ztab release run as a real process', () => {
  it('cancels the release when Ctrl-C arrives while it waits, with the --json error on stderr', async () => {
    const cli = await startCli('pending');
    await until(() => cli.output().stderr.includes(`ztab: waiting for the owner to approve release ${releaseId}`), 'the CLI waits');
    cli.signal('SIGINT');
    expect(await cli.exited).toBe(31);
    expect(cli.bridge.seen).toContain(`POST /api/releases/${releaseId}/cancel`);
    expect(cli.bridge.seen).not.toContain(`POST /api/releases/${releaseId}/collect`);
    const { stdout, stderr } = cli.output();
    expect(stdout).toBe('');
    expect(JSON.parse(stderr.slice(stderr.indexOf('{')))).toMatchObject({ ok: false, error: { code: 'interrupted', details: { reason: 'release_cancelled', releaseId } } });
  }, 30_000);

  it('removes the private file on SIGINT, forwards the signal and exits 128 + n, never printing the value', async () => {
    const cli = await startCli('approved');
    await until(() => existsSync(cli.recordFile), 'the child started');
    const started = recordSchema.parse(JSON.parse(readFileSync(cli.recordFile, 'utf8')));
    expect([started.content, started.bridgeVariables, existsSync(started.valuePath)]).toEqual([planted, [], true]);
    cli.signal('SIGINT');
    await until(() => recordSchema.parse(JSON.parse(readFileSync(cli.recordFile, 'utf8'))).signals.includes('SIGINT'), 'the child got SIGINT');
    await until(() => !existsSync(started.valuePath), 'the file was removed');
    expect(await readdir(cli.runtime)).toEqual([]);
    cli.signal('SIGTERM');
    expect(await cli.exited).toBe(143);
    const { stdout, stderr } = cli.output();
    expect(stdout).toBe('');
    expect(`${stdout}${stderr}`).not.toContain(planted);
    expect(cli.bridge.seen).toContain(`POST /api/releases/${releaseId}/report`);
  }, 30_000);
});
