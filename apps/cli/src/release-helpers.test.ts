import { EventEmitter } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { registryReleasesOutputSchema, releaseAgentDetailOutputSchema, releaseCollectOutputSchema, releasePublicSchema } from '#core/contract/index.js';

import { cliSurface, runCli } from './cli.js';
import { execCredentialExpiry, gitCredentialAttributes, readAllStdin } from './release-helpers.js';

const agentToken = 'ztab_00000000-0000-4000-8000-000000000071_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const now = Date.parse('2026-11-20T08:00:00.250Z');
const profileId = '00000000-0000-4000-8000-000000000062';
const releaseId = '00000000-0000-4000-8000-000000000082';
const planted = 'ztab-planted-helper-value-7d1a5c93e2f0';
const kubeExecInfo = '{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","spec":{"interactive":false}}';

type Target = Record<string, unknown> & { kind: string };
type ReleaseValue = { kind: 'token'; value: string } | { kind: 'basic'; username: string; password: string };

const kubeTarget: Target = { kind: 'kubectl_exec_credential', expirySeconds: 600 };
const gitTarget: Target = { kind: 'git_credential', host: 'git.example.com', username: 'agent' };
const stdoutTarget: Target = { kind: 'stdout' };

const agentProfile = (target: Target) => ({
  id: profileId,
  name: 'helper',
  description: '',
  secret: { pool: 'fleet-test', name: 'helper-secret' },
  target,
  command: null,
  grantMode: 'approval',
  leaseUntil: null,
});

const releaseOf = (status: string, subcommand = 'exec-credential') => ({
  id: releaseId,
  credential: { id: '00000000-0000-4000-8000-000000000071', name: 'node-exec' },
  profile: { id: profileId, name: 'helper' },
  secret: { id: '00000000-0000-4000-8000-000000000042', pool: 'fleet-test', name: 'helper-secret' },
  profileConfigVersion: 1,
  status,
  clientRef: null,
  claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand },
  peer: '127.0.0.1',
  bindingHash: 'b'.repeat(64),
  decidedBy: status === 'pending' ? null : 'owner',
  openedLease: false,
  createdAt: '2026-11-20T08:00:00.000Z',
  decidedAt: null,
  collectableUntil: null,
  collectedAt: null,
  expiresAt: null,
  secretVersion: status === 'collected' ? 4 : null,
  refusal: null,
  report: null,
});

interface FakeOptions {
  target?: Target;
  collectTarget?: Target;
  value?: ReleaseValue;
  leaseUntil?: string | null;
  requestStatus?: 'pending' | 'approved';
  onCollect?: () => void;
}

interface Seen {
  method: string;
  path: string;
  body: unknown;
}

const respond = (data: unknown): Response => new Response(JSON.stringify({ ok: true, data }), { status: 200 });

const fakeBridge = (options: FakeOptions = {}) => {
  const seen: Seen[] = [];
  const target = options.target ?? kubeTarget;
  const route = (method: string, path: string): Response => {
    if (method === 'GET' && path === '/api/registry/releases') return respond(registryReleasesOutputSchema.parse([agentProfile(target)]));
    if (method === 'POST' && path === '/api/releases') return respond(releasePublicSchema.parse(releaseOf(options.requestStatus ?? 'approved')));
    if (method === 'GET' && path === `/api/releases/${releaseId}`) {
      return respond(releaseAgentDetailOutputSchema.parse({ release: releaseOf('approved'), profile: agentProfile(target) }));
    }
    if (method === 'POST' && path === `/api/releases/${releaseId}/collect`) {
      options.onCollect?.();
      return respond(
        releaseCollectOutputSchema.parse({
          release: releaseOf('collected'),
          profile: agentProfile(options.collectTarget ?? target),
          secret: { pool: 'fleet-test', name: 'helper-secret', version: 4 },
          value: options.value ?? { kind: 'token', value: planted },
          leaseUntil: options.leaseUntil ?? null,
        }),
      );
    }
    return new Response(JSON.stringify({ ok: false, error: { code: 'not_found', message: `${method} ${path}` } }), { status: 404 });
  };
  const fetchImpl: typeof fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? 'GET';
    seen.push({ method, path: url.pathname, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    return Promise.resolve(route(method, url.pathname));
  });
  return { seen, fetchImpl };
};

let dir: string;
let tokenFile: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'ztab-release-helpers-'));
  tokenFile = join(dir, 'agent-token');
  await writeFile(tokenFile, `${agentToken}\n`, { mode: 0o600 });
});

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await rm(dir, { recursive: true, force: true });
});

interface RunOptions {
  fake?: ReturnType<typeof fakeBridge>;
  env?: Record<string, string>;
  stdin?: string;
  signals?: EventEmitter;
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
  vi.spyOn(console, 'error').mockImplementation(capture(stderr));
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout.push(String(chunk));
    return true;
  });
  const stdin = Readable.from([options.stdin ?? '']);
  try {
    await runCli(['node', 'ztab', ...args], {
      env: { ZTAB_SERVER: 'https://bridge.example.test', ZTAB_TOKEN_FILE: tokenFile, ...options.env },
      fetchImpl: fake.fetchImpl,
      release: { signals: options.signals ?? new EventEmitter(), pollMs: 5, now: () => now, stdin },
    });
  } finally {
    vi.restoreAllMocks();
  }
  const err = stderr.join('\n');
  const jsonStart = err.indexOf('{');
  return {
    seen: fake.seen,
    calls: fake.seen.map((call) => `${call.method} ${call.path}`),
    stdout: stdout.join(''),
    stderr: err,
    envelope: jsonStart < 0 ? null : envelopeSchema.parse(JSON.parse(err.slice(jsonStart))),
    exitCode: Number(process.exitCode ?? 0),
    stdinRead: stdin.readableDidRead,
  };
};

const reasonOf = (envelope: z.output<typeof envelopeSchema> | null): unknown => z.looseObject({ reason: z.unknown() }).safeParse(envelope?.error?.details).data?.reason;

const claimOf = (seen: readonly Seen[]): unknown => z.object({ claim: z.unknown() }).parse(seen.find((call) => call.method === 'POST' && call.path === '/api/releases')?.body).claim;

const fullFlow = ['GET /api/registry/releases', 'POST /api/releases', `POST /api/releases/${releaseId}/collect`];

describe('ztab release exec-credential', () => {
  it('prints only the ExecCredential with the token and an expiry of now + expirySeconds, and sends no report', async () => {
    const run = await ztab(['--json', 'release', 'exec-credential', 'helper'], { env: { KUBERNETES_EXEC_INFO: kubeExecInfo } });
    expect(run.exitCode).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual({
      apiVersion: 'client.authentication.k8s.io/v1',
      kind: 'ExecCredential',
      status: { token: planted, expirationTimestamp: '2026-11-20T08:10:00Z' },
    });
    expect(run.stdout.endsWith('}\n')).toBe(true);
    expect(run.calls).toEqual(fullFlow);
    expect(claimOf(run.seen)).toMatchObject({ freeArgs: [], subcommand: 'exec-credential', cwd: process.cwd() });
    expect(run.stderr).not.toContain(planted);
  });

  it('cuts the expiry to the end of the lease and never extends it', async () => {
    const cut = await ztab(['release', 'exec-credential', 'helper'], { fake: fakeBridge({ leaseUntil: '2026-11-20T08:04:30.900Z' }) });
    expect(JSON.parse(cut.stdout)).toMatchObject({ status: { expirationTimestamp: '2026-11-20T08:04:30Z' } });
    const later = await ztab(['release', 'exec-credential', 'helper'], { fake: fakeBridge({ leaseUntil: '2026-11-20T09:00:00.000Z' }) });
    expect(JSON.parse(later.stdout)).toMatchObject({ status: { expirationTimestamp: '2026-11-20T08:10:00Z' } });
    expect(execCredentialExpiry(now, 60, null)).toBe('2026-11-20T08:01:00Z');
  });

  it('refuses KUBERNETES_EXEC_INFO of another apiVersion or shape before contacting the bridge', async () => {
    const beta = await ztab(['--json', 'release', 'exec-credential', 'helper'], {
      env: { KUBERNETES_EXEC_INFO: '{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","spec":{"interactive":false}}' },
    });
    expect([beta.exitCode, beta.envelope?.error?.code, beta.envelope?.error?.details, beta.stdout, beta.seen]).toEqual([
      2,
      'validation',
      { reason: 'exec_info_api_version', apiVersion: 'client.authentication.k8s.io/v1beta1' },
      '',
      [],
    ]);
    for (const info of ['not json', '{"kind":"ExecCredential"}']) {
      const broken = await ztab(['--json', 'release', 'exec-credential', 'helper'], { env: { KUBERNETES_EXEC_INFO: info } });
      expect([info, broken.exitCode, reasonOf(broken.envelope), broken.stdout, broken.seen]).toEqual([info, 2, 'exec_info_invalid', '', []]);
    }
    const blank = await ztab(['release', 'exec-credential', 'helper'], { env: { KUBERNETES_EXEC_INFO: '' } });
    expect(blank.exitCode).toBe(0);
  });

  it('checks KUBERNETES_EXEC_INFO after the server, the token and the insecure_server check, as decision 3 of US-077 records', async () => {
    const beta = '{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","spec":{"interactive":false}}';
    const insecure = await ztab(['--json', 'release', 'exec-credential', 'helper'], { env: { ZTAB_SERVER: 'http://bridge.example.test', KUBERNETES_EXEC_INFO: beta } });
    expect([insecure.exitCode, reasonOf(insecure.envelope), insecure.seen]).toEqual([2, 'insecure_server', []]);
    const tokenless = await ztab(['--json', 'release', 'exec-credential', 'helper'], { env: { ZTAB_TOKEN_FILE: join(dir, 'missing-token'), KUBERNETES_EXEC_INFO: beta } });
    expect([tokenless.exitCode, tokenless.envelope?.error?.code, reasonOf(tokenless.envelope), tokenless.seen]).toEqual([2, 'validation', 'ENOENT', []]);
  });

  it('waits for the owner with the release id on stderr and keeps stdout for the credential', async () => {
    const run = await ztab(['--json', 'release', 'exec-credential', 'helper'], { fake: fakeBridge({ requestStatus: 'pending' }) });
    expect(run.stderr).toContain(`ztab: waiting for the owner to approve release ${releaseId}`);
    expect(JSON.parse(run.stdout)).toMatchObject({ kind: 'ExecCredential' });
    const timedOut = await ztab(['--json', 'release', 'exec-credential', 'helper', '--wait-timeout', '0'], { fake: fakeBridge({ requestStatus: 'pending' }) });
    expect([timedOut.exitCode, timedOut.envelope?.error?.details, timedOut.stdout]).toEqual([6, { reason: 'release_pending', releaseId }, '']);
  });

  it('refuses a profile of another target, a plain http server and a basic value, printing nothing', async () => {
    const mismatch = await ztab(['--json', 'release', 'exec-credential', 'helper'], { fake: fakeBridge({ target: stdoutTarget }) });
    expect([mismatch.exitCode, reasonOf(mismatch.envelope), mismatch.calls, mismatch.stdout]).toEqual([2, 'target_mismatch', ['GET /api/registry/releases'], '']);
    expect(mismatch.stderr).toContain('belongs to ztab release print, not to ztab release exec-credential');
    const insecure = await ztab(['--json', 'release', 'exec-credential', 'helper'], { env: { ZTAB_SERVER: 'http://bridge.example.test' } });
    expect([insecure.exitCode, reasonOf(insecure.envelope), insecure.seen]).toEqual([2, 'insecure_server', []]);
    const basic = await ztab(['--json', 'release', 'exec-credential', 'helper'], { fake: fakeBridge({ value: { kind: 'basic', username: 'u', password: planted } }) });
    expect([basic.exitCode, reasonOf(basic.envelope), basic.stdout]).toEqual([2, 'target_value_kind', '']);
  });

  it('discards the value when the profile changed during the wait or the CLI was interrupted during the collect', async () => {
    const changed = await ztab(['--json', 'release', 'exec-credential', 'helper'], { fake: fakeBridge({ collectTarget: { kind: 'kubectl_exec_credential', expirySeconds: 3600 } }) });
    expect([changed.exitCode, reasonOf(changed.envelope), changed.stdout]).toEqual([6, 'release_profile_changed', '']);
    const signals = new EventEmitter();
    const interrupted = await ztab(['--json', 'release', 'exec-credential', 'helper'], { signals, fake: fakeBridge({ onCollect: () => signals.emit('SIGINT') }) });
    expect([interrupted.exitCode, reasonOf(interrupted.envelope), interrupted.stdout]).toEqual([31, 'release_interrupted', '']);
    expect(interrupted.stderr).not.toContain(planted);
  });

  it('puts invocation and option errors on stderr', async () => {
    const missing = await ztab(['--json', 'release', 'exec-credential']);
    expect([missing.stdout, missing.exitCode, missing.envelope?.error?.code]).toEqual(['', 2, 'validation']);
    const timeout = await ztab(['--json', 'release', 'exec-credential', 'helper', '--wait-timeout', 'soon']);
    expect([timeout.stdout, timeout.exitCode, timeout.envelope?.error?.code, timeout.seen]).toEqual(['', 2, 'validation', []]);
  });
});

describe('ztab release git-credential', () => {
  const gitRequest = 'protocol=https\nhost=git.example.com\npath=org/repo.git\n\n';

  it('answers get for the https host of the profile with the profile username and the token', async () => {
    const run = await ztab(['release', 'git-credential', 'helper', 'get'], { fake: fakeBridge({ target: gitTarget }), stdin: gitRequest });
    expect([run.exitCode, run.stdout]).toEqual([0, `username=agent\npassword=${planted}\n`]);
    expect(run.calls).toEqual(fullFlow);
    expect(claimOf(run.seen)).toMatchObject({ freeArgs: [], subcommand: 'git-credential' });
  });

  it('answers a basic value with its own username', async () => {
    const run = await ztab(['release', 'git-credential', 'helper', 'get'], {
      fake: fakeBridge({ target: { kind: 'git_credential', host: 'git.example.com' }, value: { kind: 'basic', username: 'robot', password: planted } }),
      stdin: gitRequest,
    });
    expect(run.stdout).toBe(`username=robot\npassword=${planted}\n`);
  });

  it('refuses another host, another protocol or a request without them, without a release and printing nothing', async () => {
    for (const request of [
      'protocol=https\nhost=other.example.com\n\n',
      'protocol=http\nhost=git.example.com\n\n',
      'protocol=https\nhost=git.example.com:8443\n\n',
      'protocol=https\n\nhost=git.example.com\n',
      '',
    ]) {
      const run = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], { fake: fakeBridge({ target: gitTarget }), stdin: request });
      expect([request, run.exitCode, reasonOf(run.envelope), run.calls, run.stdout]).toEqual([request, 2, 'git_host_mismatch', ['GET /api/registry/releases'], '']);
    }
  });

  it('does nothing for store, erase or any other operation, without reading a token or contacting the bridge', async () => {
    for (const operation of ['store', 'erase', 'capabilities']) {
      process.exitCode = 2;
      const run = await ztab(['--json', 'release', 'git-credential', 'helper', operation], { env: { ZTAB_TOKEN_FILE: join(dir, 'missing-token') }, stdin: 'protocol=https\n' });
      expect([operation, run.exitCode, run.stdout, run.stderr, run.seen, run.stdinRead]).toEqual([operation, 0, '', '', [], false]);
    }
  });

  it('refuses a token without a username and a value the line protocol cannot carry', async () => {
    const bare = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], { fake: fakeBridge({ target: { kind: 'git_credential', host: 'git.example.com' } }), stdin: gitRequest });
    expect([bare.exitCode, reasonOf(bare.envelope), bare.stdout]).toEqual([2, 'target_value_kind', '']);
    for (const value of [`${planted}\nhost=evil.example.com`, `${planted}\r`, `${planted}\u0000`]) {
      const run = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], { fake: fakeBridge({ target: gitTarget, value: { kind: 'token', value } }), stdin: gitRequest });
      expect([run.exitCode, reasonOf(run.envelope), run.stdout]).toEqual([2, 'git_value_invalid', '']);
      expect(run.stderr).not.toContain(planted);
    }
    const user = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], {
      fake: fakeBridge({ target: { kind: 'git_credential', host: 'git.example.com' }, value: { kind: 'basic', username: 'a\nb', password: planted } }),
      stdin: gitRequest,
    });
    expect([user.exitCode, reasonOf(user.envelope)]).toEqual([2, 'git_value_invalid']);
  });

  it('refuses a profile of another target and a plain http server', async () => {
    const mismatch = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], { fake: fakeBridge({ target: kubeTarget }), stdin: gitRequest });
    expect([mismatch.exitCode, reasonOf(mismatch.envelope), mismatch.stdout]).toEqual([2, 'target_mismatch', '']);
    const insecure = await ztab(['--json', 'release', 'git-credential', 'helper', 'get'], { env: { ZTAB_SERVER: 'http://10.0.0.5' }, stdin: gitRequest });
    expect([insecure.exitCode, reasonOf(insecure.envelope), insecure.seen, insecure.stdinRead]).toEqual([2, 'insecure_server', [], false]);
    const timeout = await ztab(['--json', 'release', 'git-credential', 'helper', 'get', '--wait-timeout', '-1'], { stdin: gitRequest });
    expect([timeout.exitCode, timeout.envelope?.error?.code, timeout.stdout]).toEqual([2, 'validation', '']);
  });
});

describe('ztab release print', () => {
  it('runs on the process defaults when the caller injects nothing', async () => {
    const fake = fakeBridge({ target: stdoutTarget });
    const written: string[] = [];
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    });
    const listeners = process.listenerCount('SIGINT');
    await runCli(['node', 'ztab', 'release', 'print', 'helper'], { fetchImpl: fake.fetchImpl });
    expect([written.join(''), process.exitCode, process.listenerCount('SIGINT')]).toEqual([planted, 0, listeners]);
    expect(fake.seen.map((call) => call.path)).toEqual(fullFlow.map((call) => call.split(' ')[1]));
  });

  it('answers an ungranted profile like the bridge does, printing nothing', async () => {
    const run = await ztab(['--json', 'release', 'print', 'other'], { fake: fakeBridge({ target: stdoutTarget }) });
    expect([run.exitCode, run.envelope?.error?.code, reasonOf(run.envelope), run.calls, run.stdout]).toEqual([4, 'forbidden', 'release_not_granted', ['GET /api/registry/releases'], '']);
  });

  it('prints the token alone and a basic value as one line of JSON, with no envelope even under --json', async () => {
    const token = await ztab(['--json', 'release', 'print', 'helper'], { fake: fakeBridge({ target: stdoutTarget }) });
    expect([token.exitCode, token.stdout]).toEqual([0, planted]);
    expect(claimOf(token.seen)).toMatchObject({ subcommand: 'print' });
    const basic = await ztab(['release', 'print', 'helper'], { fake: fakeBridge({ target: stdoutTarget, value: { kind: 'basic', username: 'robot', password: planted } }) });
    expect(basic.stdout).toBe(JSON.stringify({ username: 'robot', password: planted }));
  });

  it('refuses a profile of another target and a plain http server', async () => {
    const mismatch = await ztab(['--json', 'release', 'print', 'helper'], { fake: fakeBridge({ target: gitTarget }) });
    expect([mismatch.exitCode, reasonOf(mismatch.envelope), mismatch.stdout]).toEqual([2, 'target_mismatch', '']);
    expect(mismatch.stderr).toContain('belongs to ztab release git-credential, not to ztab release print');
    const insecure = await ztab(['--json', 'release', 'print', 'helper'], { env: { ZTAB_SERVER: 'http://bridge.example.test' } });
    expect([insecure.exitCode, reasonOf(insecure.envelope), insecure.seen]).toEqual([2, 'insecure_server', []]);
  });
});

describe('release helper building blocks', () => {
  it('reads git credential attributes up to the blank line; the last value of a key wins', () => {
    expect([...gitCredentialAttributes('protocol=https\nhost=a\nnoise\n=x\nhost=b\nurl=https://u=v\n\nhost=c\n')]).toEqual([
      ['protocol', 'https'],
      ['host', 'b'],
      ['url', 'https://u=v'],
    ]);
  });

  it('reads all of standard input as UTF-8 text', async () => {
    const zl = Buffer.from('zł', 'utf8');
    await expect(readAllStdin(Readable.from([zl.subarray(0, 2), zl.subarray(2), Buffer.from('\nhost=a')]))).resolves.toBe('zł\nhost=a');
  });

  it('lists the three helper commands on the CLI surface', () => {
    expect(cliSurface().commands).toEqual(expect.arrayContaining(['release exec-credential', 'release git-credential', 'release print']));
  });
});
