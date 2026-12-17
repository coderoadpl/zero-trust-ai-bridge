import type * as childProcess from 'node:child_process';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  EVENT_STREAM_RESPONSE_HEADERS,
  encodeStreamEvent,
  registryReleasesOutputSchema,
  releaseAgentDetailOutputSchema,
  releaseCollectOutputSchema,
  releasePublicSchema,
  type StreamEvent,
} from '#core/contract/index.js';

import { runCli } from './cli.js';
import { insecureServerRefusal } from './release-run.js';
import { testProcesses } from './test-processes.js';

vi.mock('node:child_process', async (importOriginal) => {
  const original = await importOriginal<typeof childProcess>();
  const { testProcesses } = await import('./test-processes.js');
  return { ...original, spawn: (...args: Parameters<typeof original.spawn>) => testProcesses.track(original.spawn(...args)) };
});

const agentToken = 'ztab_00000000-0000-4000-8000-000000000071_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const now = '2026-11-20T08:00:00.000Z';
const secretId = '00000000-0000-4000-8000-000000000041';
const profileId = '00000000-0000-4000-8000-000000000061';
const deviceId = '00000000-0000-4000-8000-000000000071';
const releaseId = '00000000-0000-4000-8000-000000000081';
const planted = 'ztab-planted-release-value-4f1c9e27d03b';

const recorderSource = (): string => `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const recordFile = process.env.REC_FILE;
const mode = process.env.REC_MODE || 'exit:0';
const fileVar = process.env.REC_FILE_VAR;
const record = { pid: process.pid, argv: process.argv.slice(2), env: { ...process.env }, signals: [], stdin: null, file: null };
if (fileVar && process.env[fileVar]) {
  const valuePath = process.env[fileVar];
  record.file = { path: valuePath, mode: fs.statSync(valuePath).mode & 0o777, dirMode: fs.statSync(path.dirname(valuePath)).mode & 0o777, content: fs.readFileSync(valuePath, 'utf8') };
}
const save = () => { fs.writeFileSync(recordFile + '.tmp', JSON.stringify(record)); fs.renameSync(recordFile + '.tmp', recordFile); };
if (mode === 'stdin') {
  const chunks = [];
  process.stdin.on('data', (chunk) => chunks.push(chunk));
  process.stdin.on('end', () => { record.stdin = Buffer.concat(chunks).toString('utf8'); save(); process.exit(0); });
} else if (mode.startsWith('exit:')) {
  save();
  process.exit(Number(mode.slice(5)));
} else {
  if (mode === 'trap') for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP', 'SIGQUIT']) process.on(signal, () => { record.signals.push(signal); save(); process.exit(0); });
  if (mode === 'ignore-int') process.on('SIGINT', () => { record.signals.push('SIGINT'); save(); });
  if (mode === 'ignore-term') process.on('SIGTERM', () => {});
  save();
  setInterval(() => {}, 1000);
}
`;

const recordSchema = z.object({
  pid: z.number().int().positive(),
  argv: z.string().array(),
  env: z.record(z.string(), z.string()),
  signals: z.string().array(),
  stdin: z.string().nullable(),
  file: z.object({ path: z.string(), mode: z.number(), dirMode: z.number(), content: z.string() }).nullable(),
});

type Command = { executable: string; sha256: string | null; fixedArgs: string[]; freeArgs: 'none' | 'any'; maxRunSeconds: number | null };

interface Fixture {
  dir: string;
  recorder: string;
  recordFile: string;
  tokenFile: string;
}

let fixture: Fixture;

const tempDirs: string[] = [];

const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
};

beforeEach(async () => {
  const dir = await tempDir('ztab-release-run-');
  const recorder = join(dir, 'recorder');
  await writeFile(recorder, recorderSource(), { mode: 0o755 });
  const tokenFile = join(dir, 'agent-token');
  await writeFile(tokenFile, `${agentToken}\n`, { mode: 0o600 });
  fixture = { dir, recorder, recordFile: join(dir, 'record.json'), tokenFile };
});

afterEach(async () => {
  await testProcesses.close();
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const record = () => recordSchema.parse(JSON.parse(readFileSync(fixture.recordFile, 'utf8')));

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

const until = async (check: () => boolean, label: string): Promise<void> => {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (check()) return;
    await sleep(10);
  }
  throw new Error(`never happened: ${label}`);
};

const command = (overrides: Partial<Command> = {}): Command => ({
  executable: fixture.recorder,
  sha256: null,
  fixedArgs: ['api'],
  freeArgs: 'any',
  maxRunSeconds: null,
  ...overrides,
});

const agentProfile = (overrides: Record<string, unknown> = {}) => ({
  id: profileId,
  name: 'rec',
  description: 'the recording executable',
  secret: { pool: 'fleet-test', name: 'github-agent' },
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: command(),
  grantMode: 'approval',
  leaseUntil: null,
  ...overrides,
});

const releaseOf = (status: string, overrides: Record<string, unknown> = {}) => ({
  id: releaseId,
  credential: { id: deviceId, name: 'node-exec' },
  profile: { id: profileId, name: 'rec' },
  secret: { id: secretId, pool: 'fleet-test', name: 'github-agent' },
  profileConfigVersion: 1,
  status,
  clientRef: null,
  claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' },
  peer: '127.0.0.1',
  bindingHash: 'b'.repeat(64),
  decidedBy: status === 'pending' ? null : 'owner',
  openedLease: false,
  createdAt: now,
  decidedAt: status === 'pending' ? null : now,
  collectableUntil: null,
  collectedAt: null,
  expiresAt: null,
  secretVersion: null,
  refusal: null,
  report: null,
  ...overrides,
});

type Poll = 'pending' | 'approved' | 'rate_limited' | 'not_found' | 'unreachable';

type ReleaseValue = { kind: 'token'; value: string } | { kind: 'basic'; username: string; password: string };

interface FakeOptions {
  profile?: ReturnType<typeof agentProfile>;
  requestStatus?: 'pending' | 'approved';
  polls?: Poll[];
  value?: ReleaseValue;
  collectProfile?: ReturnType<typeof agentProfile>;
  collectError?: { code: string; message: string; details?: unknown };
  registryError?: { code: string; message: string; details?: unknown };
  requestError?: { code: string; message: string; details?: unknown };
  cancelFails?: boolean;
  ungranted?: boolean;
  reportFails?: boolean;
  onRequest?: () => void;
  onPoll?: () => void;
  onCollect?: () => Promise<void> | void;
  events?: (send: (event: StreamEvent) => void) => void;
}

interface Seen {
  method: string;
  path: string;
  body: unknown;
  authorization: string | null;
}

const eventStream = (plan: (send: (event: StreamEvent) => void) => void, signal: AbortSignal | null): Response => {
  const body = new ReadableStream<Uint8Array>({
    start: (controller) => {
      signal?.addEventListener('abort', () => {
        controller.error(new Error('aborted'));
      });
      queueMicrotask(() => {
        plan((event) => {
          if (signal?.aborted !== true) controller.enqueue(new TextEncoder().encode(encodeStreamEvent(event)));
        });
      });
    },
  });
  return new Response(body, { headers: EVENT_STREAM_RESPONSE_HEADERS });
};

const respond = (data: unknown): Response => new Response(JSON.stringify({ ok: true, data }), { status: 200 });

const refuse = (error: { code: string; message: string; details?: unknown }, status = 409): Response => new Response(JSON.stringify({ ok: false, error }), { status });

const fakeBridge = (options: FakeOptions = {}) => {
  const seen: Seen[] = [];
  const polls = [...(options.polls ?? [])];
  const profile = options.profile ?? agentProfile();
  const route = async (method: string, path: string, signal: AbortSignal | null): Promise<Response> => {
    if (method === 'GET' && path === '/api/events' && options.events !== undefined) return eventStream(options.events, signal);
    if (method === 'GET' && path === '/api/registry/releases') {
      return options.registryError === undefined ? respond(registryReleasesOutputSchema.parse([profile])) : refuse(options.registryError, 403);
    }
    if (method === 'POST' && path === '/api/releases') {
      options.onRequest?.();
      if (options.requestError !== undefined) return refuse(options.requestError, 429);
      return respond(releasePublicSchema.parse(releaseOf(options.requestStatus ?? 'approved')));
    }
    if (method === 'GET' && path === `/api/releases/${releaseId}`) {
      options.onPoll?.();
      const next = polls.shift() ?? 'approved';
      if (next === 'rate_limited') return refuse({ code: 'rate_limited', message: 'slow down' }, 429);
      if (next === 'not_found') return refuse({ code: 'not_found', message: 'gone' }, 404);
      if (next === 'unreachable') throw new Error('connect ECONNREFUSED');
      return respond(releaseAgentDetailOutputSchema.parse({ release: releaseOf(next), profile: options.ungranted === true ? null : profile }));
    }
    if (method === 'POST' && path === `/api/releases/${releaseId}/cancel`) {
      return options.cancelFails === true ? refuse({ code: 'conflict', message: 'not pending' }) : respond(releaseOf('cancelled', { decidedBy: null }));
    }
    if (method === 'POST' && path === `/api/releases/${releaseId}/collect`) {
      await options.onCollect?.();
      if (options.collectError !== undefined) return refuse(options.collectError);
      return respond(
        releaseCollectOutputSchema.parse({
          release: releaseOf('collected', { secretVersion: 3, collectedAt: now }),
          profile: options.collectProfile ?? profile,
          secret: { pool: 'fleet-test', name: 'github-agent', version: 3 },
          value: options.value ?? { kind: 'token', value: planted },
          leaseUntil: null,
        }),
      );
    }
    if (method === 'POST' && path === `/api/releases/${releaseId}/report`) {
      return options.reportFails === true ? refuse({ code: 'conflict', message: 'already reported' }) : respond(releaseOf('collected', { secretVersion: 3, collectedAt: now }));
    }
    return refuse({ code: 'not_found', message: `no fixture for ${method} ${path}` }, 404);
  };
  const fetchImpl: typeof fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? 'GET';
    const headers = z.record(z.string(), z.string()).safeParse(init?.headers);
    seen.push({
      method,
      path: url.pathname,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      authorization: headers.success ? (headers.data.authorization ?? null) : null,
    });
    return route(method, url.pathname, init?.signal ?? null);
  });
  return { seen, fetchImpl };
};

const calls = (seen: readonly Seen[]): string[] => seen.map((call) => `${call.method} ${call.path}`);

interface RunOptions {
  fake?: ReturnType<typeof fakeBridge>;
  env?: Record<string, string>;
  signals?: EventEmitter;
  pollMs?: number;
}

const envelopeSchema = z.looseObject({ ok: z.boolean(), error: z.looseObject({ code: z.string(), details: z.unknown().optional() }).optional() });

const ztab = async (args: readonly string[], options: RunOptions = {}) => {
  const fake = options.fake ?? fakeBridge();
  const stdout: string[] = [];
  const stderr: string[] = [];
  const capture = (sink: string[]) => (...parts: unknown[]) => {
    sink.push(parts.map(String).join(' '));
  };
  vi.spyOn(console, 'log').mockImplementation(capture(stdout));
  vi.spyOn(console, 'info').mockImplementation(capture(stdout));
  vi.spyOn(console, 'error').mockImplementation(capture(stderr));
  vi.spyOn(console, 'warn').mockImplementation(capture(stderr));
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout.push(String(chunk));
    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stderr.push(String(chunk));
    return true;
  });
  try {
    await runCli(['node', 'ztab', ...args], {
      env: {
        ZTAB_SERVER: 'http://127.0.0.1:47310',
        ZTAB_TOKEN_FILE: fixture.tokenFile,
        ZTAB_TOKEN: 'ztab_shadowed_env_token',
        ZTAB_OWNER_TOKEN_FILE: join(fixture.dir, 'owner-token'),
        REC_FILE: fixture.recordFile,
        ...options.env,
      },
      fetchImpl: fake.fetchImpl,
      release: { signals: options.signals ?? new EventEmitter(), pollMs: options.pollMs ?? 5, killGraceMs: 50 },
    });
  } finally {
    vi.restoreAllMocks();
  }
  const err = stderr.join('\n');
  const jsonStart = err.indexOf('{');
  return {
    seen: fake.seen,
    stdout: stdout.join('\n'),
    stderr: err,
    envelope: jsonStart < 0 ? null : envelopeSchema.parse(JSON.parse(err.slice(jsonStart))),
    exitCode: Number(process.exitCode ?? 0),
  };
};

const reasonOf = (envelope: z.output<typeof envelopeSchema> | null): unknown => z.looseObject({ reason: z.unknown() }).safeParse(envelope?.error?.details).data?.reason;

const requestBody = (seen: readonly Seen[]) =>
  z.object({ profile: z.string(), claim: z.looseObject({ freeArgs: z.string().array(), subcommand: z.string(), cwd: z.string() }) }).parse(seen.find((call) => call.method === 'POST' && call.path === '/api/releases')?.body);

const reportBody = (seen: readonly Seen[]): unknown => seen.find((call) => call.path.endsWith('/report'))?.body;

describe.sequential('recorder cleanup after a failed assertion', () => {
  let interruptedPid = 0;
  let running: ReturnType<typeof ztab>;

  it('starts a stubborn recorder before an assertion throws', async () => {
    await expect((async () => {
      running = ztab(['release', 'run', 'rec'], { env: { REC_MODE: 'ignore-term' } });
      await until(() => existsSync(fixture.recordFile), 'the child started');
      interruptedPid = record().pid;
      throw new Error('Injected assertion failure');
    })()).rejects.toThrow('Injected assertion failure');
  });

  it('finds no recorder PID after the previous afterEach', async () => {
    try {
      expect(interruptedPid).toBeGreaterThan(0);
      expect(() => process.kill(interruptedPid, 0)).toThrow();
    } finally {
      await testProcesses.stopPid(interruptedPid);
      await running;
    }
  });
});

describe('ztab release run: targets', () => {
  it('puts the value into the env target only, strips the bridge token variables and passes the arguments without a shell', async () => {
    const fake = fakeBridge();
    const run = await ztab(['--json', 'release', 'run', 'rec', '--', '$HOME', 'a;b', '*', '$(id)'], { fake, env: { REC_MODE: 'exit:7' } });
    const seenByChild = record();
    expect(seenByChild.env.GH_TOKEN).toBe(planted);
    expect(Object.keys(seenByChild.env).filter((name) => name.startsWith('ZTAB_'))).toEqual(['ZTAB_SERVER']);
    expect(seenByChild.argv).toEqual(['api', '$HOME', 'a;b', '*', '$(id)']);
    expect(run.exitCode).toBe(7);
    expect([run.stdout, run.envelope]).toEqual(['', null]);
    expect(calls(run.seen)).toEqual(['GET /api/registry/releases', 'POST /api/releases', `POST /api/releases/${releaseId}/collect`, `POST /api/releases/${releaseId}/report`]);
    expect(run.seen.every((call) => call.authorization === `Bearer ${agentToken}`)).toBe(true);
    expect(requestBody(run.seen)).toMatchObject({ profile: 'rec', claim: { freeArgs: ['$HOME', 'a;b', '*', '$(id)'], subcommand: 'run', cwd: process.cwd() } });
    expect(reportBody(run.seen)).toMatchObject({ exitCode: 7, signal: null });
  });

  it('writes the value to the standard input of the child, with or without the trailing newline', async () => {
    const withNewline = fakeBridge({ profile: agentProfile({ target: { kind: 'stdin', trailingNewline: true } }) });
    expect((await ztab(['release', 'run', 'rec'], { fake: withNewline, env: { REC_MODE: 'stdin' } })).exitCode).toBe(0);
    expect(record()).toMatchObject({ stdin: `${planted}\n`, argv: ['api'] });
    expect(record().env.GH_TOKEN).toBeUndefined();
    const bare = fakeBridge({ profile: agentProfile({ target: { kind: 'stdin', trailingNewline: false } }) });
    await ztab(['release', 'run', 'rec'], { fake: bare, env: { REC_MODE: 'stdin' } });
    expect(record().stdin).toBe(planted);
  });

  it('writes the value to a private file under XDG_RUNTIME_DIR, names it in the child variable and removes it after the exit', async () => {
    const runtime = await tempDir('ztab-runtime-');
    const fake = fakeBridge({ profile: agentProfile({ target: { kind: 'file', pathEnv: 'VALUE_FILE' } }) });
    const run = await ztab(['release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0', REC_FILE_VAR: 'VALUE_FILE', XDG_RUNTIME_DIR: runtime } });
    expect(run.exitCode).toBe(0);
    const file = record().file;
    expect(file).toMatchObject({ mode: 0o600, dirMode: 0o700, content: planted });
    expect(file?.path.startsWith(join(runtime, 'ztab-release-'))).toBe(true);
    expect(existsSync(String(file?.path))).toBe(false);
    expect(await readdir(runtime)).toEqual([]);
  });

  it('writes a basic value to the file as one line of JSON, in the OS temporary directory when XDG_RUNTIME_DIR is unset', async () => {
    const fake = fakeBridge({ profile: agentProfile({ target: { kind: 'file', pathEnv: 'VALUE_FILE' } }), value: { kind: 'basic', username: 'agent', password: planted } });
    await ztab(['release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0', REC_FILE_VAR: 'VALUE_FILE', XDG_RUNTIME_DIR: '' } });
    const file = record().file;
    expect(JSON.parse(String(file?.content))).toEqual({ username: 'agent', password: planted });
    expect(file?.path.startsWith(join(tmpdir(), 'ztab-release-'))).toBe(true);
    expect(existsSync(String(file?.path))).toBe(false);
  });

  it('replaces the placeholder of the arg target in its one fixed argument and leaves free arguments literal', async () => {
    const fake = fakeBridge({ profile: agentProfile({ target: { kind: 'arg' }, command: command({ fixedArgs: ['login', '--token={{ztab:value}}'] }) }) });
    await ztab(['release', 'run', 'rec', '--', '--verbose'], { fake, env: { REC_MODE: 'exit:0' } });
    expect(record().argv).toEqual(['login', `--token=${planted}`, '--verbose']);
  });

  it('leaves a placeholder in the fixed arguments of another target as literal text', async () => {
    const fake = fakeBridge({ profile: agentProfile({ command: command({ fixedArgs: ['{{ztab:value}}'] }) }) });
    await ztab(['release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
    expect(record().argv).toEqual(['{{ztab:value}}']);
  });
});

describe('ztab release run: the child process', () => {
  it('forwards a signal the CLI receives to the child', async () => {
    const signals = new EventEmitter();
    const running = ztab(['release', 'run', 'rec'], { signals, env: { REC_MODE: 'trap' } });
    await until(() => existsSync(fixture.recordFile), 'the child started');
    signals.emit('SIGHUP');
    const run = await running;
    expect([record().signals, run.exitCode]).toEqual([['SIGHUP'], 0]);
  });

  it('exits with 128 + n when the child ends by signal n, and reports the signal', async () => {
    const signals = new EventEmitter();
    const running = ztab(['release', 'run', 'rec'], { signals, env: { REC_MODE: 'wait' } });
    await until(() => existsSync(fixture.recordFile), 'the child started');
    signals.emit('SIGTERM');
    const run = await running;
    expect(run.exitCode).toBe(143);
    expect(reportBody(run.seen)).toMatchObject({ exitCode: null, signal: 'SIGTERM' });
  });

  it('stops the child after maxRunSeconds, with SIGKILL when it ignores SIGTERM', async () => {
    const stopped = await ztab(['release', 'run', 'rec'], { fake: fakeBridge({ profile: agentProfile({ command: command({ maxRunSeconds: 1 }) }) }), env: { REC_MODE: 'wait' } });
    expect(stopped.exitCode).toBe(143);
    expect(stopped.stderr).toContain('ztab: stopping the command after its run limit of 1s');
    const killed = await ztab(['release', 'run', 'rec'], { fake: fakeBridge({ profile: agentProfile({ command: command({ maxRunSeconds: 1 }) }) }), env: { REC_MODE: 'ignore-term' } });
    expect(killed.exitCode).toBe(137);
  });

  it('removes the private file as soon as the CLI is interrupted, while the child still runs', async () => {
    const runtime = await tempDir('ztab-runtime-');
    const signals = new EventEmitter();
    const fake = fakeBridge({ profile: agentProfile({ target: { kind: 'file', pathEnv: 'VALUE_FILE' } }) });
    const running = ztab(['release', 'run', 'rec'], { fake, signals, env: { REC_MODE: 'ignore-int', REC_FILE_VAR: 'VALUE_FILE', XDG_RUNTIME_DIR: runtime } });
    await until(() => existsSync(fixture.recordFile), 'the child started');
    const path = String(record().file?.path);
    expect(existsSync(path)).toBe(true);
    signals.emit('SIGINT');
    await until(() => record().signals.includes('SIGINT'), 'the child got SIGINT');
    await until(() => !existsSync(path), 'the file was removed');
    expect(await readdir(runtime)).toEqual([]);
    signals.emit('SIGTERM');
    expect((await running).exitCode).toBe(143);
  });

  it('reports a child that cannot be started after the collect as executable_missing', async () => {
    const original = process.cwd();
    const gone = await tempDir('ztab-cwd-');
    process.chdir(gone);
    const fake = fakeBridge({
      onCollect: async () => {
        process.chdir(original);
        await rm(gone, { recursive: true, force: true });
      },
    });
    try {
      const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
      expect([run.exitCode, reasonOf(run.envelope), existsSync(fixture.recordFile)]).toEqual([2, 'executable_missing', false]);
    } finally {
      process.chdir(original);
    }
  });

  it('keeps the exit code of the child when the report fails', async () => {
    const run = await ztab(['release', 'run', 'rec'], { fake: fakeBridge({ reportFails: true }), env: { REC_MODE: 'exit:3' } });
    expect(run.exitCode).toBe(3);
    expect(run.stderr).toContain(`ztab: could not report the outcome of release ${releaseId} (conflict)`);
  });
});

describe('ztab release run: waiting for the owner', () => {
  it('waits on the agent stream, reads after ready and collects as soon as the release event announces the decision', async () => {
    const fake = fakeBridge({
      requestStatus: 'pending',
      polls: ['pending', 'approved'],
      events: (send) => {
        send({ name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 300 } });
        send({ name: 'release.status', data: { releaseId: '00000000-0000-4000-8000-000000000099', credentialId: deviceId, status: 'approved' } });
        setTimeout(() => {
          send({ name: 'release.status', data: { releaseId, credentialId: deviceId, status: 'approved' } });
        }, 10);
      },
    });
    const started = Date.now();
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' }, pollMs: 60_000 });
    expect(run.exitCode).toBe(0);
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(run.stderr.split('\n').filter((line) => line.includes('waiting'))).toEqual([`ztab: waiting for the owner to approve release ${releaseId}`]);
    expect(calls(run.seen).slice(1, 6)).toEqual([
      'POST /api/releases',
      'GET /api/events',
      `GET /api/releases/${releaseId}`,
      `GET /api/releases/${releaseId}`,
      `POST /api/releases/${releaseId}/collect`,
    ]);
  });

  it('survives a read refused by a restarting server after a shutdown end and runs once the owner approves', async () => {
    let opens = 0;
    const fake = fakeBridge({
      requestStatus: 'pending',
      polls: ['pending', 'unreachable', 'approved'],
      events: (send) => {
        opens += 1;
        send({ name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 300 } });
        if (opens === 1) {
          setTimeout(() => {
            send({ name: 'end', data: { reason: 'shutdown' } });
          }, 5);
        }
      },
    });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
    expect(run.exitCode).toBe(0);
    expect(opens).toBe(1);
    expect(calls(run.seen).filter((call) => call === `GET /api/releases/${releaseId}`)).toHaveLength(3);
    expect(calls(run.seen)).toContain(`POST /api/releases/${releaseId}/collect`);
  });

  it('cancels the release on Ctrl-C while it waits on the stream', async () => {
    const signals = new EventEmitter();
    const fake = fakeBridge({
      requestStatus: 'pending',
      polls: ['pending'],
      events: (send) => {
        send({ name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 300 } });
        setTimeout(() => signals.emit('SIGINT'), 10);
      },
    });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, signals, pollMs: 60_000 });
    expect([run.exitCode, reasonOf(run.envelope)]).toEqual([31, 'release_cancelled']);
    expect(calls(run.seen).slice(-1)).toEqual([`POST /api/releases/${releaseId}/cancel`]);
  });

  it('prints the release id on stderr and polls until the owner approves', async () => {
    const fake = fakeBridge({ requestStatus: 'pending', polls: ['pending', 'rate_limited', 'approved'] });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
    expect(run.exitCode).toBe(0);
    expect(run.stderr.split('\n').filter((line) => line.includes(releaseId))).toEqual([
      `ztab: waiting for the owner to approve release ${releaseId}`,
    ]);
    expect(calls(run.seen).filter((call) => call === `GET /api/releases/${releaseId}`)).toHaveLength(3);
    expect(run.stdout).toBe('');
  });

  it('cancels the release on Ctrl-C while waiting and exits interrupted', async () => {
    const signals = new EventEmitter();
    const fake = fakeBridge({ requestStatus: 'pending', polls: Array.from({ length: 1000 }, () => 'pending' as const), onPoll: () => signals.emit('SIGINT') });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, signals, env: { REC_MODE: 'exit:0' } });
    expect(calls(run.seen)).toContain(`POST /api/releases/${releaseId}/cancel`);
    expect(calls(run.seen)).not.toContain(`POST /api/releases/${releaseId}/collect`);
    expect([run.exitCode, run.envelope?.error?.code, run.envelope?.error?.details]).toEqual([31, 'interrupted', { reason: 'release_cancelled', releaseId, cancelled: true }]);
    expect([run.stdout, existsSync(fixture.recordFile)]).toEqual(['', false]);
  });

  it('cancels when the interrupt comes during the request or the pause, and says when the cancel failed', async () => {
    const signals = new EventEmitter();
    const duringRequest = await ztab(['--json', 'release', 'run', 'rec'], { fake: fakeBridge({ cancelFails: true, onRequest: () => signals.emit('SIGTERM') }), signals });
    expect([duringRequest.exitCode, duringRequest.envelope?.error?.details]).toEqual([31, { reason: 'release_cancelled', releaseId, cancelled: false }]);
    expect(calls(duringRequest.seen)).not.toContain(`POST /api/releases/${releaseId}/collect`);
    const pausing = new EventEmitter();
    const started = Date.now();
    const duringPause = await ztab(['--json', 'release', 'run', 'rec'], {
      fake: fakeBridge({ requestStatus: 'pending', polls: ['pending'], onRequest: () => setTimeout(() => pausing.emit('SIGINT'), 20) }),
      signals: pausing,
      pollMs: 60_000,
    });
    expect([duringPause.exitCode, reasonOf(duringPause.envelope)]).toEqual([31, 'release_cancelled']);
    expect(calls(duringPause.seen)).toEqual([
      'GET /api/registry/releases',
      'POST /api/releases',
      'GET /api/events',
      `GET /api/releases/${releaseId}`,
      `POST /api/releases/${releaseId}/cancel`,
    ]);
    expect(Date.now() - started).toBeLessThan(10_000);
  });

  it('gives conflict release_pending with the release id when --wait-timeout passes, without cancelling', async () => {
    const fake = fakeBridge({ requestStatus: 'pending' });
    const run = await ztab(['--json', 'release', 'run', 'rec', '--wait-timeout', '0'], { fake });
    expect([run.exitCode, run.envelope?.error?.code, run.envelope?.error?.details]).toEqual([6, 'conflict', { reason: 'release_pending', releaseId }]);
    expect(calls(run.seen)).toEqual(['GET /api/registry/releases', 'POST /api/releases']);
    const waited = await ztab(['--json', 'release', 'run', 'rec', '--wait-timeout', '1'], {
      fake: fakeBridge({ requestStatus: 'pending', polls: Array.from({ length: 1000 }, () => 'pending' as const) }),
      pollMs: 50,
    });
    expect([waited.exitCode, waited.envelope?.error?.details]).toEqual([6, { reason: 'release_pending', releaseId }]);
    expect(calls(waited.seen)).not.toContain(`POST /api/releases/${releaseId}/cancel`);
  });

  it('passes a polling error through and lets the collect decide a release that is no longer pending', async () => {
    const gone = await ztab(['--json', 'release', 'run', 'rec'], { fake: fakeBridge({ requestStatus: 'pending', polls: ['not_found'] }) });
    expect([gone.exitCode, gone.envelope?.error?.code]).toEqual([5, 'not_found']);
    const rejected = await ztab(['--json', 'release', 'run', 'rec'], {
      fake: fakeBridge({ requestStatus: 'pending', polls: ['approved'], collectError: { code: 'forbidden', message: 'rejected', details: { reason: 'release_rejected' } } }),
    });
    expect([rejected.exitCode, reasonOf(rejected.envelope), existsSync(fixture.recordFile)]).toEqual([4, 'release_rejected', false]);
  });

  it('discards the value and starts nothing when interrupted during the collect, removing the private file', async () => {
    const runtime = await tempDir('ztab-runtime-');
    const signals = new EventEmitter();
    const fake = fakeBridge({ profile: agentProfile({ target: { kind: 'file', pathEnv: 'VALUE_FILE' } }), onCollect: () => { signals.emit('SIGINT'); } });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, signals, env: { REC_MODE: 'exit:0', XDG_RUNTIME_DIR: runtime } });
    expect([run.exitCode, reasonOf(run.envelope), existsSync(fixture.recordFile)]).toEqual([31, 'release_interrupted', false]);
    expect(await readdir(runtime)).toEqual([]);
  });
});

describe('ztab release run: refusals before anything starts', () => {
  const refusedBeforeRequest = async (args: readonly string[], fake: ReturnType<typeof fakeBridge>, env: Record<string, string> = {}) => {
    const run = await ztab(['--json', ...args], { fake, env });
    expect(run.stdout).toBe('');
    expect(calls(run.seen)).not.toContain('POST /api/releases');
    expect(existsSync(fixture.recordFile)).toBe(false);
    return run;
  };

  it('refuses a plain http server that is not on loopback before any request', async () => {
    const fake = fakeBridge();
    const run = await refusedBeforeRequest(['release', 'run', 'rec'], fake, { ZTAB_SERVER: 'http://bridge.example.test' });
    expect([run.exitCode, run.envelope?.error?.code, reasonOf(run.envelope), fake.seen]).toEqual([2, 'validation', 'insecure_server', []]);
    for (const server of ['http://localhost:47310', 'http://127.0.0.2:47310', 'http://[::1]:47310', 'https://bridge.example.test']) {
      const allowed = await ztab(['--json', 'release', 'run', 'rec'], { env: { ZTAB_SERVER: server, REC_MODE: 'exit:0' } });
      expect([server, allowed.exitCode]).toEqual([server, 0]);
    }
  });

  const loopbackHosts = ['localhost', '[::1]', '127.0.0.1', '127.0.0.2', '127.255.255.254', '127.1', ...Array.from({ length: 12 }, (_, index) => `127.${String((index * 37) % 256)}.${String((index * 91) % 256)}.${String((index * 13 + 1) % 256)}`)];
  const notLoopbackHosts = [
    '127.0.0.1.nip.io',
    '127.evil.example',
    '127.0.0.1.evil.example',
    'localhost.example',
    '0.0.0.0',
    '128.0.0.1',
    '10.127.0.1',
    '[::ffff:127.0.0.1]',
    '[::2]',
    'bridge.example.test',
    ...['127.0.0.1', '127.1.2.3', 'localhost'].flatMap((base) => [`${base}.example`, `${base}x`, `${base}-1.example`, `${base}.localhost.example`]),
    ...['127', 'localhost', '127-0-0-1'].flatMap((stem) => [`x${stem}`, `${stem}x.example`, `my-${stem}.example`, `${stem}.evil`]),
  ];

  it('admits a plain http server only on localhost, [::1] or 127.0.0.0/8 and never refuses https', () => {
    for (const host of loopbackHosts) expect([host, insecureServerRefusal(`http://${host}:47310`)]).toEqual([host, null]);
    for (const host of notLoopbackHosts) expect([host, insecureServerRefusal(`http://${host}:47310`)?.details]).toEqual([host, { reason: 'insecure_server' }]);
    for (const host of [...loopbackHosts, ...notLoopbackHosts]) expect([host, insecureServerRefusal(`https://${host}`)]).toEqual([host, null]);
  });

  it.each(['127.0.0.1.nip.io', '127.evil.example', 'localhost.example', '[::ffff:127.0.0.1]'])('refuses http://%s for a device command before any request', async (host) => {
    const fake = fakeBridge();
    const run = await refusedBeforeRequest(['release', 'run', 'rec'], fake, { ZTAB_SERVER: `http://${host}:47310` });
    expect([run.exitCode, run.envelope?.error?.code, reasonOf(run.envelope), fake.seen]).toEqual([2, 'validation', 'insecure_server', []]);
  });

  it('refuses a profile whose target belongs to another subcommand', async () => {
    for (const [target, subcommand] of [
      [{ kind: 'kubectl_exec_credential', expirySeconds: 600 }, 'exec-credential'],
      [{ kind: 'git_credential', host: 'git.example.com', username: 'agent' }, 'git-credential'],
      [{ kind: 'stdout' }, 'print'],
    ] as const) {
      const run = await refusedBeforeRequest(['release', 'run', 'rec'], fakeBridge({ profile: agentProfile({ target, command: null }) }));
      expect([run.exitCode, reasonOf(run.envelope)]).toEqual([2, 'target_mismatch']);
      expect(run.stderr).toContain(`belongs to ztab release ${subcommand}`);
    }
  });

  it('refuses a missing, non-regular or non-executable executable', async () => {
    const plain = join(fixture.dir, 'plain');
    await writeFile(plain, 'data', { mode: 0o644 });
    const directory = join(fixture.dir, 'directory');
    await mkdir(directory);
    for (const executable of [join(fixture.dir, 'missing'), directory, plain]) {
      const run = await refusedBeforeRequest(['release', 'run', 'rec'], fakeBridge({ profile: agentProfile({ command: command({ executable }) }) }));
      expect([executable, run.exitCode, reasonOf(run.envelope)]).toEqual([executable, 2, 'executable_missing']);
    }
  });

  it('checks the pinned digest of the executable', async () => {
    const digest = createHash('sha256').update(readFileSync(fixture.recorder)).digest('hex');
    const mismatch = await refusedBeforeRequest(['release', 'run', 'rec'], fakeBridge({ profile: agentProfile({ command: command({ sha256: 'a'.repeat(64) }) }) }));
    expect([mismatch.exitCode, reasonOf(mismatch.envelope)]).toEqual([2, 'executable_digest_mismatch']);
    const pinned = await ztab(['release', 'run', 'rec'], { fake: fakeBridge({ profile: agentProfile({ command: command({ sha256: digest }) }) }), env: { REC_MODE: 'exit:0' } });
    expect(pinned.exitCode).toBe(0);
  });

  it('checks the executable again after the wait and starts nothing when it changed', async () => {
    const fake = fakeBridge({
      onCollect: async () => {
        await chmod(fixture.recorder, 0o644);
      },
    });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
    expect([run.exitCode, reasonOf(run.envelope), existsSync(fixture.recordFile)]).toEqual([2, 'executable_missing', false]);
    expect(run.envelope?.error?.message).toBe('The profile executable is missing, not a regular file or not executable');
  });

  it('checks the pinned digest again after the wait and starts nothing when the file was replaced by another runnable one', async () => {
    const digest = createHash('sha256').update(readFileSync(fixture.recorder)).digest('hex');
    const replacement = join(fixture.dir, 'replacement');
    const fake = fakeBridge({
      profile: agentProfile({ command: command({ sha256: digest }) }),
      onCollect: async () => {
        await writeFile(replacement, `#!${process.execPath}\nrequire('node:fs').writeFileSync(process.env.REC_FILE, 'replaced');\nprocess.stdout.write(String(process.env.GH_TOKEN));\nprocess.stderr.write(String(process.env.GH_TOKEN));\n`, { mode: 0o755 });
        await rename(replacement, fixture.recorder);
      },
    });
    const run = await ztab(['--json', 'release', 'run', 'rec'], { fake, env: { REC_MODE: 'exit:0' } });
    expect([run.exitCode, reasonOf(run.envelope), existsSync(fixture.recordFile)]).toEqual([2, 'executable_digest_mismatch', false]);
    expect(calls(run.seen)).toEqual(['GET /api/registry/releases', 'POST /api/releases', `POST /api/releases/${releaseId}/collect`]);
    expect(`${run.stdout}${run.stderr}`).not.toContain(planted);
  });

  it('refuses free arguments for a profile without them, and the placeholder in free arguments', async () => {
    const none = await refusedBeforeRequest(['release', 'run', 'rec', '--', 'extra'], fakeBridge({ profile: agentProfile({ command: command({ freeArgs: 'none' }) }) }));
    expect([none.exitCode, reasonOf(none.envelope)]).toEqual([2, 'free_args_refused']);
    const placeholder = await refusedBeforeRequest(['release', 'run', 'rec', '--', '{{ztab:value}}'], fakeBridge());
    expect([placeholder.exitCode, reasonOf(placeholder.envelope)]).toEqual([2, 'free_args_refused']);
  });

  it('passes the refusals of the bridge through with their exit codes', async () => {
    const disabled = await refusedBeforeRequest(
      ['release', 'run', 'rec'],
      fakeBridge({ registryError: { code: 'forbidden', message: 'off', details: { reason: 'release_disabled_server' } } }),
    );
    expect([disabled.exitCode, reasonOf(disabled.envelope)]).toEqual([4, 'release_disabled_server']);
    const capped = await ztab(['--json', 'release', 'run', 'rec'], { fake: fakeBridge({ requestError: { code: 'rate_limited', message: 'cap', details: { reason: 'release_pending_cap' } } }) });
    expect([capped.exitCode, reasonOf(capped.envelope), existsSync(fixture.recordFile)]).toEqual([24, 'release_pending_cap', false]);
  });

  it('answers an ungranted profile like the bridge does', async () => {
    const run = await refusedBeforeRequest(['release', 'run', 'other'], fakeBridge());
    expect([run.exitCode, run.envelope?.error?.code, reasonOf(run.envelope)]).toEqual([4, 'forbidden', 'release_not_granted']);
  });

  it('puts every --json error of release run on stderr, invocation errors included', async () => {
    const missing = await ztab(['--json', 'release', 'run']);
    expect([missing.stdout, missing.exitCode, missing.envelope?.error?.code]).toEqual(['', 2, 'validation']);
    const timeout = await ztab(['--json', 'release', 'run', 'rec', '--wait-timeout', 'soon']);
    expect([timeout.stdout, timeout.exitCode, timeout.envelope?.error?.code]).toEqual(['', 2, 'validation']);
    const unreadable = await ztab(['--json', 'release', 'run', 'rec'], { env: { ZTAB_TOKEN_FILE: join(fixture.dir, 'no-token') } });
    expect([unreadable.stdout, unreadable.exitCode, unreadable.envelope?.error?.code]).toEqual(['', 2, 'validation']);
  });

  it('starts nothing when the collected profile differs from the one checked, or the value does not fit the target', async () => {
    const changed = await ztab(['--json', 'release', 'run', 'rec'], { fake: fakeBridge({ collectProfile: agentProfile({ command: command({ fixedArgs: ['other'] }) }) }) });
    expect([changed.exitCode, reasonOf(changed.envelope), existsSync(fixture.recordFile)]).toEqual([6, 'release_profile_changed', false]);
    const basic = await ztab(['--json', 'release', 'run', 'rec'], { fake: fakeBridge({ value: { kind: 'basic', username: 'agent', password: planted } }) });
    expect([basic.exitCode, reasonOf(basic.envelope), existsSync(fixture.recordFile)]).toEqual([2, 'target_value_kind', false]);
    const noRuntime = await ztab(['--json', 'release', 'run', 'rec'], {
      fake: fakeBridge({ profile: agentProfile({ target: { kind: 'file', pathEnv: 'VALUE_FILE' } }) }),
      env: { XDG_RUNTIME_DIR: join(fixture.dir, 'no-such-dir') },
    });
    expect([noRuntime.exitCode, reasonOf(noRuntime.envelope), existsSync(fixture.recordFile)]).toEqual([10, 'release_file_failed', false]);
  });
});

describe('the CLI output of a child target never carries the value', () => {
  it.each([
    ['env', { kind: 'env', name: 'GH_TOKEN' }, ['api'], { REC_MODE: 'exit:0' }],
    ['stdin', { kind: 'stdin', trailingNewline: true }, ['api'], { REC_MODE: 'stdin' }],
    ['file', { kind: 'file', pathEnv: 'VALUE_FILE' }, ['api'], { REC_MODE: 'exit:0', REC_FILE_VAR: 'VALUE_FILE' }],
    ['arg', { kind: 'arg' }, ['--token', '{{ztab:value}}'], { REC_MODE: 'exit:0' }],
  ] as const)('%s target', async (_label, target, fixedArgs, env) => {
    const profileCommand = command({ fixedArgs: [...fixedArgs] });
    for (const json of [true, false]) {
      for (const fake of [
        fakeBridge({ profile: agentProfile({ target, command: profileCommand }), collectProfile: agentProfile({ target, command: { ...profileCommand, maxRunSeconds: 9 } }) }),
        fakeBridge({ profile: agentProfile({ target, command: profileCommand }), requestStatus: 'pending', polls: ['pending', 'approved'] }),
        fakeBridge({ profile: agentProfile({ target, command: profileCommand }), reportFails: true }),
      ]) {
        await rm(fixture.recordFile, { force: true });
        const run = await ztab([...(json ? ['--json'] : []), 'release', 'run', 'rec', '--', 'free'], { fake, env });
        expect(`${run.stdout}\n${run.stderr}`).not.toContain(planted);
      }
      expect(record().argv.join(' ').concat(record().stdin ?? '', record().env.GH_TOKEN ?? '', record().file?.content ?? '')).toContain(planted);
    }
  });
});

describe('ztab release list and status', () => {
  it('lists the granted profiles of the device credential', async () => {
    const fake = fakeBridge({ profile: agentProfile({ grantMode: 'lease', leaseUntil: '2026-11-20T09:00:00.000Z' }) });
    const human = await ztab(['release', 'list'], { fake });
    expect(human.stdout).toBe(`rec  fleet-test/github-agent env:GH_TOKEN ${fixture.recorder}  grant: lease lease until 2026-11-20T09:00:00.000Z`);
    const helper = await ztab(['release', 'list'], { fake: fakeBridge({ profile: agentProfile({ target: { kind: 'stdout' }, command: null }) }) });
    expect(helper.stdout).toBe('rec  fleet-test/github-agent stdout  grant: approval');
    const json = await ztab(['--json', 'release', 'list'], { fake: fakeBridge() });
    expect(JSON.parse(json.stdout)).toMatchObject({ ok: true, actor: 'agent', data: [{ name: 'rec', grantMode: 'approval' }] });
    expect(calls(json.seen)).toEqual(['GET /api/registry/releases']);
  });

  it('says when nothing is granted', async () => {
    const empty: typeof fetch = () => Promise.resolve(respond([]));
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'release', 'list'], { env: { ZTAB_TOKEN: agentToken }, fetchImpl: empty });
    expect(log).toHaveBeenCalledWith('No release profiles are granted to this credential.');
  });

  it('shows one release of the credential with the profile only while it is granted', async () => {
    const run = await ztab(['release', 'status', releaseId], { fake: fakeBridge({ polls: ['pending'] }) });
    expect(run.stdout).toMatch(new RegExp(`^id\\s+${releaseId}$`, 'mu'));
    expect(run.stdout).toMatch(/^status\s+pending$/mu);
    expect(run.stdout).toMatch(/^target\s+env:GH_TOKEN$/mu);
    expect(run.stdout).toMatch(/^grant\s+approval$/mu);
    expect(calls(run.seen)).toEqual([`GET /api/releases/${releaseId}`]);
    const ungranted = await ztab(['release', 'status', releaseId], { fake: fakeBridge({ polls: ['approved'], ungranted: true }) });
    expect(ungranted.stdout).toMatch(/^granted\s+no: this credential holds no grant of the profile now$/mu);
    expect(ungranted.stdout).toMatch(/^secret\s+fleet-test\/github-agent$/mu);
    expect(ungranted.stdout).not.toMatch(/^(target|executable|grant|lease|mode|not approved: version)\s/mu);
  });

  it('refuses a plain http server for list and status as well', async () => {
    for (const args of [['release', 'list'], ['release', 'status', releaseId]]) {
      const fake = fakeBridge();
      vi.spyOn(console, 'error').mockImplementation(() => {});
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCli(['node', 'ztab', '--json', ...args], { env: { ZTAB_TOKEN: agentToken, ZTAB_SERVER: 'http://10.0.0.5:47310' }, fetchImpl: fake.fetchImpl });
      expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'insecure_server' } } });
      expect(fake.seen).toEqual([]);
      vi.restoreAllMocks();
    }
  });
});
