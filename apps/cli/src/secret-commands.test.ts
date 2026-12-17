import { chmod, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';

import { cliSurface, runCli } from './cli.js';
import { readSecretValue } from './secret-input.js';

const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const planted = 'planted-secret-VALUE-0123456789abcdef';
const now = '2026-11-13T08:00:00.000Z';
const poolId = '00000000-0000-4000-8000-000000000031';
const devPoolId = '00000000-0000-4000-8000-000000000033';
const secretId = '00000000-0000-4000-8000-000000000041';

const pool = { id: poolId, name: 'personal-apis', description: '', createdAt: now, updatedAt: now };
const devPool = { ...pool, id: devPoolId, name: 'dev' };

const secret = {
  id: secretId,
  pool: 'personal-apis',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [
    { host: 'api.todoist.com', scheme: 'https' },
    { host: 'legacy.todoist.com', port: 8080, scheme: 'http' },
  ],
  extraRequestHeaders: ['X-Old'],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [
    { version: 1, valueLength: planted.length, createdAt: now, supersededAt: now, usableUntil: '2026-11-13T09:00:00.000Z', destroyedAt: null },
    { version: 2, valueLength: planted.length, createdAt: now, supersededAt: null, usableUntil: null, destroyedAt: now },
  ],
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const basicSecret = { ...secret, id: '00000000-0000-4000-8000-000000000042', name: 'basic', placement: { kind: 'basic' } };

const usage = {
  secretId,
  records: [{ seq: 4, at: now, callKind: 'probe', operationRecordId: null, credentialId: null }],
  nextCursor: null,
  credentials: [{ id: '00000000-0000-4000-8000-000000000051', name: 'todo-assistant', executionMode: 'approval' }],
  buckets: { callsPerMinute: { limit: 60, used: 1 }, callsPerDay: { limit: 2000, used: 3 } },
};

interface Seen {
  method: string;
  path: string;
  body: unknown;
}

const routes: Readonly<Record<string, unknown>> = {
  'GET /api/secret-pools': [
    { ...pool, secretCount: 2 },
    { ...devPool, secretCount: 0 },
  ],
  'POST /api/secret-pools': pool,
  [`DELETE /api/secret-pools/${devPoolId}`]: { pool: devPool },
  'GET /api/secrets': [secret, basicSecret],
  'POST /api/secrets': { secret, warnings: [{ reason: 'insecure_transport', message: 'host legacy.todoist.com:8080 uses http' }] },
  [`GET /api/secrets/${secretId}`]: secret,
  [`PATCH /api/secrets/${secretId}`]: { secret, warnings: [] },
  [`POST /api/secrets/${secretId}/rotate`]: { secret },
  [`POST /api/secrets/${basicSecret.id}/rotate`]: { secret: basicSecret },
  [`POST /api/secrets/${secretId}/rollback`]: { secret },
  [`POST /api/secrets/${secretId}/revoke`]: { secret: { ...secret, revokedAt: now } },
  [`GET /api/secrets/${secretId}/usage?limit=100`]: usage,
};

const router = (seen: Seen[], overrides: Readonly<Record<string, unknown>> = {}): typeof fetch =>
  vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? 'GET';
    const path = `${url.pathname}${url.search}`;
    seen.push({ method, path, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    const key = `${method} ${path}`;
    const data = Object.hasOwn(overrides, key) ? overrides[key] : routes[key];
    return Promise.resolve(
      new Response(
        JSON.stringify(data === undefined ? { ok: false, error: { code: 'not_found', message: `no fixture for ${method} ${path}` } } : { ok: true, data }),
        { status: data === undefined ? 404 : 200 },
      ),
    );
  });

const tempDirs: string[] = [];

const tempDir = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-secret-cli-'));
  tempDirs.push(dir);
  return dir;
};

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const ownerEnv = async (): Promise<NodeJS.ProcessEnv> => {
  const file = join(await tempDir(), 'owner-token');
  await writeFile(file, `${ownerToken}\n`, { mode: 0o600 });
  return { ZTAB_OWNER_TOKEN_FILE: file };
};

const valueFile = async (content: string, mode = 0o600): Promise<string> => {
  const file = join(await tempDir(), 'value');
  await writeFile(file, content, { mode });
  await chmod(file, mode);
  return file;
};

const envelopeSchema = z.looseObject({
  ok: z.boolean(),
  data: z.unknown().optional(),
  error: z.looseObject({ code: z.string(), details: z.unknown().optional() }).optional(),
});

interface CliRun {
  seen: Seen[];
  stdout: string;
  stderr: string;
  envelope: z.output<typeof envelopeSchema>;
  exitCode: number | string | null | undefined;
}

const ztab = async (
  args: readonly string[],
  options: { stdin?: string; json?: boolean; routes?: Readonly<Record<string, unknown>> } = {},
): Promise<CliRun> => {
  const seen: Seen[] = [];
  const out: string[] = [];
  const errOut: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
    out.push(String(line));
  });
  vi.spyOn(console, 'error').mockImplementation((line: unknown) => {
    errOut.push(String(line));
  });
  const originalStdin = process.stdin;
  if (options.stdin !== undefined) Object.defineProperty(process, 'stdin', { configurable: true, value: Readable.from([options.stdin]) });
  try {
    await runCli(['node', 'ztab', ...(options.json === false ? [] : ['--json']), ...args], { env: await ownerEnv(), fetchImpl: router(seen, options.routes) });
  } finally {
    Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
    vi.restoreAllMocks();
  }
  const stdout = out.join('\n');
  return {
    seen,
    stdout,
    stderr: errOut.join('\n'),
    envelope: options.json === false ? { ok: process.exitCode === 0 } : envelopeSchema.parse(JSON.parse(stdout)),
    exitCode: process.exitCode,
  };
};

const reason = (run: CliRun): string | undefined => z.looseObject({ reason: z.string() }).safeParse(run.envelope.error?.details).data?.reason;

describe('ztab pool', () => {
  it('creates, lists and deletes pools by name', async () => {
    const created = await ztab(['pool', 'create', 'personal-apis', '--description', 'Personal APIs']);
    expect(created.seen).toEqual([{ method: 'POST', path: '/api/secret-pools', body: { name: 'personal-apis', description: 'Personal APIs' } }]);
    expect(created.envelope).toMatchObject({ ok: true, data: { name: 'personal-apis' } });

    const plain = await ztab(['pool', 'create', 'personal-apis']);
    expect(plain.seen[0]?.body).toEqual({ name: 'personal-apis' });

    const listed = await ztab(['pool', 'list'], { json: false });
    expect(listed.stdout).toContain('personal-apis  2 secrets');

    const deleted = await ztab(['pool', 'delete', 'dev']);
    expect(deleted.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secret-pools', `DELETE /api/secret-pools/${devPoolId}`]);

    const missing = await ztab(['pool', 'delete', 'nope']);
    expect(missing.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(missing.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.not_found);
  });

  it('prints an empty pool list and human pool create and delete lines', async () => {
    expect((await ztab(['pool', 'list'], { json: false, routes: { 'GET /api/secret-pools': [] } })).stdout).toBe('No secret pools.');
    expect((await ztab(['pool', 'create', 'personal-apis'], { json: false })).stdout).toContain(poolId);
    expect((await ztab(['pool', 'delete', 'dev'], { json: false })).stdout).toContain('deleted  dev');
  });
});

describe('ztab secret create', () => {
  it('reads the value from stdin, parses placement, hosts, headers and limits, and never prints the value', async () => {
    const run = await ztab(
      [
        'secret',
        'create',
        'personal-apis/todoist',
        '--value-file',
        '-',
        '--placement',
        'header:Authorization:bearer',
        '--host',
        'api.todoist.com',
        '--host',
        'legacy.todoist.com:8080',
        '--allow-http',
        'legacy.todoist.com',
        '--allow-header',
        'X-Api-Version',
        '--approval',
        'auto',
        '--calls-per-minute',
        '10',
        '--calls-per-day',
        '100',
        '--grace',
        '1h',
        '--description',
        'Todoist',
      ],
      { stdin: `${planted}\n` },
    );

    expect(run.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secret-pools', 'POST /api/secrets']);
    expect(run.seen[1]?.body).toEqual({
      poolId,
      name: 'todoist',
      value: planted,
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [
        { host: 'api.todoist.com', scheme: 'https' },
        { host: 'legacy.todoist.com', port: 8080, scheme: 'http' },
      ],
      extraRequestHeaders: ['X-Api-Version'],
      approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 10, callsPerDay: 100 },
      graceSeconds: 3600,
      description: 'Todoist',
    });
    expect(run.envelope.ok).toBe(true);
    expect(run.stdout).not.toContain(planted);
    expect(run.stderr).not.toContain(planted);
  });

  it('reads a 0600 value file and a basic username and password object', async () => {
    const tokenRun = await ztab([
      'secret',
      'create',
      'personal-apis/todoist',
      '--value-file',
      await valueFile(planted),
      '--placement',
      'query:api_key',
      '--host',
      'api.todoist.com',
    ]);
    expect(tokenRun.seen[1]?.body).toMatchObject({ value: planted, placement: { kind: 'query', name: 'api_key' } });

    const basicRun = await ztab(
      ['secret', 'create', 'personal-apis/basic', '--value-file', '-', '--placement', 'basic', '--host', 'api.example.com'],
      { stdin: JSON.stringify({ username: 'me', password: planted }) },
    );
    expect(basicRun.seen[1]?.body).toMatchObject({ value: { username: 'me', password: planted }, placement: { kind: 'basic' } });

    const human = await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', await valueFile(planted), '--placement', 'basic', '--host', 'a.example.com'], {
      json: false,
    });
    expect(human.exitCode).toBe(2);
    expect(human.stderr).not.toContain(planted);
  });

  it.each([
    ['a group-readable file', 0o640, 'mode_too_open'],
    ['a world-readable file', 0o644, 'mode_too_open'],
  ])('refuses %s', async (_label, mode, expected) => {
    const run = await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', await valueFile(planted, mode), '--placement', 'basic', '--host', 'a.example.com']);
    expect(run.envelope.ok).toBe(false);
    expect(reason(run)).toBe(expected);
    expect(run.seen).toEqual([]);
    expect(run.stdout).not.toContain(planted);
  });

  it('refuses a symlink, a directory and a missing file', async () => {
    const target = await valueFile(planted);
    const link = join(await tempDir(), 'link');
    await symlink(target, link);
    const outcomes = [
      await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', link, '--placement', 'basic', '--host', 'a.example.com']),
      await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', await tempDir(), '--placement', 'basic', '--host', 'a.example.com']),
      await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', join(await tempDir(), 'none'), '--placement', 'basic', '--host', 'a.example.com']),
    ];
    expect(outcomes.map(reason)).toEqual(['not_regular_file', 'not_regular_file', 'ENOENT']);
    expect(outcomes.every((run) => run.seen.length === 0 && run.exitCode === 2)).toBe(true);
  });

  it('refuses a value file owned by another uid and reads one owned by the caller', async () => {
    const file = await valueFile(planted);
    const uid = process.getuid?.() ?? 0;
    await expect(readSecretValue(file, { kind: 'query' }, uid + 1)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'owned_by_another_uid' } },
    });
    await expect(readSecretValue(file, { kind: 'query' }, uid)).resolves.toEqual({ ok: true, value: planted });
    await expect(readSecretValue(file, { kind: 'query' }, null)).resolves.toEqual({ ok: true, value: planted });
  });

  it('accepts no value from argv', async () => {
    const asOption = await ztab(['secret', 'create', 'personal-apis/todoist', '--value', planted, '--placement', 'basic', '--host', 'a.example.com']);
    const asArgument = await ztab(['secret', 'create', 'personal-apis/todoist', planted, '--value-file', '-', '--placement', 'basic', '--host', 'a.example.com']);
    const rotateOption = await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value', planted]);
    const attachedLong = await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', '-', `--value=${planted}`, '--placement', 'basic', '--host', 'a.example.com']);
    const attachedTypo = await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', '-', `--valu=${planted}`, '--placement', 'basic', '--host', 'a.example.com']);
    const attachedShort = await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', `-v${planted}`]);
    const asCommand = await ztab(['secret', planted]);
    const asCreateValueFile = await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', planted, '--placement', 'basic', '--host', 'a.example.com']);
    const asRotateValueFile = await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', planted]);
    const asDashedArgument = await ztab(['secret', 'create', 'personal-apis/todoist', `--${planted}`, '--value-file', '-', '--placement', 'basic', '--host', 'a.example.com']);
    const runs = [asOption, asArgument, rotateOption, attachedLong, attachedTypo, attachedShort, asCommand, asCreateValueFile, asRotateValueFile, asDashedArgument];
    for (const run of runs) {
      expect(run.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
      expect(run.exitCode).toBe(2);
      expect(run.seen.filter((request) => request.method !== 'GET')).toEqual([]);
      expect(`${run.stdout}${run.stderr}`).not.toContain(planted);
    }
    expect(runs.filter((run) => run !== asRotateValueFile).every((run) => run.seen.length === 0)).toBe(true);
    const human = await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', `--value=${planted}`], { json: false });
    expect(human.exitCode).toBe(2);
    expect(`${human.stdout}${human.stderr}`).toContain('--value=[redacted]');
    expect(`${human.stdout}${human.stderr}`).not.toContain(planted);
    const commanderMessage = (run: CliRun): string =>
      z.object({ error: z.object({ details: z.object({ message: z.string() }) }) }).parse(run.envelope).error.details.message;
    expect([attachedLong, attachedTypo, attachedShort, asCommand, asDashedArgument].map(commanderMessage)).toEqual([
      "error: unknown option '--value=[redacted]'",
      "error: unknown option '--[redacted]=[redacted]'",
      "error: unknown option '-v[redacted]'",
      "error: unknown command '[redacted]'",
      "error: unknown option '--[redacted]'",
    ]);
    expect([asCreateValueFile, asRotateValueFile].map((run) => run.envelope.error?.details)).toEqual([{ reason: 'ENOENT' }, { reason: 'ENOENT' }]);
    expect(commanderMessage(await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', '--placement']))).toBe(
      "error: unknown option '--placement'",
    );
    expect(commanderMessage(await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', '--value-fil']))).toBe(
      "error: unknown option '--value-fil'\n(Did you mean --value-file?)",
    );
    expect(commanderMessage(await ztab(['secret', 'rotat']))).toBe("error: unknown command '[redacted]'\n(Did you mean rotate?)");
    const commands = cliSurface().commands.filter((command) => command.startsWith('secret ') || command.startsWith('pool '));
    expect(commands).toEqual([
      'pool create',
      'pool list',
      'pool delete',
      'secret create',
      'secret list',
      'secret show',
      'secret set',
      'secret rotate',
      'secret probe',
      'secret rollback',
      'secret revoke',
    ]);
  });

  it('refuses malformed references, placements, hosts, limits and grace before reading the value', async () => {
    const base = ['--value-file', '-', '--placement', 'basic', '--host', 'a.example.com'];
    const outcomes = [
      await ztab(['secret', 'create', 'todoist', ...base]),
      await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', '-', '--placement', 'header:X', '--host', 'a.example.com']),
      await ztab(['secret', 'create', 'personal-apis/todoist', '--value-file', '-', '--placement', 'basic', '--host', 'a.example.com:99999']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--allow-http', 'b.example.com']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--calls-per-minute', '5']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--calls-per-minute', '0', '--calls-per-day', '5']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--calls-per-minute', '5', '--calls-per-day', 'x']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--grace', '1w']),
      await ztab(['secret', 'create', 'personal-apis/todoist', ...base, '--approval', 'never']),
    ];
    expect(outcomes.map((run) => reason(run) ?? run.envelope.error?.code)).toEqual([
      'secret_ref_invalid',
      'placement_invalid',
      'host_invalid',
      'allow_http_without_host',
      'rate_limit_incomplete',
      'count_invalid',
      'count_invalid',
      'grace_invalid',
      'validation',
    ]);
    expect(outcomes.every((run) => run.seen.length === 0)).toBe(true);
  });

  it('refuses a basic value file without a username and password object and an unknown pool', async () => {
    const basic = await ztab(['secret', 'create', 'personal-apis/basic', '--value-file', '-', '--placement', 'basic', '--host', 'a.example.com'], {
      stdin: planted,
    });
    expect(reason(basic)).toBe('value_file_invalid');
    expect(basic.stdout).not.toContain(planted);
    const unknownPool = await ztab(['secret', 'create', 'nope/todoist', '--value-file', '-', '--placement', 'query:k', '--host', 'a.example.com'], {
      stdin: planted,
    });
    expect(unknownPool.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(unknownPool.seen.map((call) => call.path)).toEqual(['/api/secret-pools']);
  });
});

describe('ztab secret list, show, set, rotate, rollback and revoke', () => {
  it('lists secrets, filtered by pool, without values', async () => {
    const all = await ztab(['secret', 'list'], { json: false });
    expect(all.stdout.split('\n')).toEqual([
      'personal-apis/todoist  v1 batch header:Authorization:bearer https://api.todoist.com,http://legacy.todoist.com:8080',
      'personal-apis/basic  v1 batch basic https://api.todoist.com,http://legacy.todoist.com:8080',
    ]);
    expect((await ztab(['secret', 'list', '--pool', 'dev'], { json: false })).stdout).toBe('No secrets.');
    expect((await ztab(['secret', 'list', '--pool', 'personal-apis'])).envelope.data).toHaveLength(2);
  });

  it('shows metadata and versions, optionally with usage, and never a value field', async () => {
    const shown = await ztab(['secret', 'show', 'personal-apis/todoist']);
    expect(shown.envelope).toMatchObject({ ok: true, data: { id: secretId, currentVersion: 1 } });
    expect(shown.stdout).not.toMatch(/"value"|"password"/u);
    const human = await ztab(['secret', 'show', 'personal-apis/todoist'], { json: false });
    expect(human.stdout).toContain('extraRequestHeaders  X-Old');
    expect(human.stdout).toContain('usable until 2026-11-13T09:00:00.000Z');
    expect(human.stdout).toContain(`destroyed ${now}`);
    const withUsage = await ztab(['secret', 'show', 'personal-apis/todoist', '--usage']);
    expect(withUsage.envelope).toMatchObject({ ok: true, data: { secret: { id: secretId }, usage: { credentials: [{ name: 'todo-assistant' }] } } });
    const humanUsage = await ztab(['secret', 'show', 'personal-apis/todoist', '--usage'], { json: false });
    expect(humanUsage.stdout).toContain('credentials          todo-assistant');
    expect(humanUsage.stdout).toContain('minuteBucket         1/60');
    expect((await ztab(['secret', 'show', 'personal-apis/missing'])).envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    const noCredentials = await ztab(['secret', 'show', 'personal-apis/todoist', '--usage'], {
      json: false,
      routes: { [`GET /api/secrets/${secretId}/usage?limit=100`]: { ...usage, credentials: [] } },
    });
    expect(noCredentials.stdout).toContain('credentials          —');
    const usageMissing = await ztab(['secret', 'show', 'personal-apis/todoist', '--usage'], {
      routes: { [`GET /api/secrets/${secretId}/usage?limit=100`]: undefined },
    });
    expect(usageMissing.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    const listMissing = await ztab(['secret', 'list'], { routes: { 'GET /api/secrets': undefined } });
    expect(listMissing.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    const poolsMissing = await ztab(['secret', 'set', 'personal-apis/todoist', '--move-to', 'dev'], { routes: { 'GET /api/secret-pools': undefined } });
    expect(poolsMissing.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('builds a binding patch from set options', async () => {
    const run = await ztab([
      'secret',
      'set',
      'personal-apis/todoist',
      '--add-host',
      'api2.todoist.com:8443',
      '--remove-host',
      'legacy.todoist.com:8080',
      '--allow-header',
      'X-Api-Version',
      '--disallow-header',
      'x-old',
      '--placement',
      'header:X-Api-Key:prefix=ApiKey ',
      '--approval',
      'auto',
      '--calls-per-minute',
      '5',
      '--grace',
      '30m',
      '--move-to',
      'dev',
    ]);
    expect(run.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secrets', 'GET /api/secret-pools', `PATCH /api/secrets/${secretId}`]);
    expect(run.seen[2]?.body).toEqual({
      hosts: [
        { host: 'api.todoist.com', scheme: 'https' },
        { host: 'api2.todoist.com', port: 8443, scheme: 'https' },
      ],
      extraRequestHeaders: ['X-Api-Version'],
      placement: { kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'ApiKey ' },
      approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 5, callsPerDay: 2000 },
      graceSeconds: 1800,
      poolId: devPoolId,
    });
    const placements: unknown[] = [];
    for (const spec of ['header:X:token', 'header:X:raw', 'json:auth.token', 'cookie:sid']) {
      placements.push((await ztab(['secret', 'set', 'personal-apis/todoist', '--placement', spec])).seen[1]?.body);
    }
    expect(placements).toEqual([
      { placement: { kind: 'header', name: 'X', scheme: 'token' } },
      { placement: { kind: 'header', name: 'X', scheme: 'raw' } },
      { placement: { kind: 'json_body', path: ['auth', 'token'] } },
      { placement: { kind: 'cookie', name: 'sid' } },
    ]);
    expect((await ztab(['secret', 'set', 'personal-apis/todoist', '--remove-host', 'legacy.todoist.com'])).seen[1]?.body).toEqual({
      hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
    });
    expect((await ztab(['secret', 'set', 'personal-apis/todoist', '--calls-per-day', '9'])).seen[1]?.body).toEqual({
      rateLimit: { callsPerMinute: 60, callsPerDay: 9 },
    });
    expect((await ztab(['secret', 'set', 'personal-apis/todoist', '--approval', 'batch'], { json: false })).stdout).toContain('approval');
  });

  it('refuses empty or malformed set options before patching', async () => {
    const outcomes = [
      await ztab(['secret', 'set', 'personal-apis/todoist']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--remove-host', 'other.example.com']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--remove-host', 'api.todoist.com:x']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--add-host', 'a:0']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--placement', 'json:']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--calls-per-minute', '-1']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--grace', 'soon']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--move-to', 'nope']),
      await ztab(['secret', 'set', 'personal-apis/missing', '--approval', 'auto']),
      await ztab(['secret', 'set', 'personal-apis/todoist', '--approval', 'sometimes']),
    ];
    expect(outcomes.map((run) => reason(run) ?? run.envelope.error?.code)).toEqual([
      'no_change',
      'host_not_listed',
      'host_invalid',
      'host_invalid',
      'placement_invalid',
      'count_invalid',
      'grace_invalid',
      'not_found',
      'not_found',
      'validation',
    ]);
    expect(outcomes.every((run) => !run.seen.some((call) => call.method === 'PATCH'))).toBe(true);
  });

  it('rotates from stdin with an optional grace window and refuses a bad grace or value file', async () => {
    const run = await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', '--grace', '90s'], { stdin: `${planted}\r\n` });
    expect(run.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secrets', `POST /api/secrets/${secretId}/rotate`]);
    expect(run.seen[1]?.body).toEqual({ value: planted, graceSeconds: 90 });
    expect(run.stdout).not.toContain(planted);
    const basic = await ztab(['secret', 'rotate', 'personal-apis/basic', '--value-file', '-'], { stdin: JSON.stringify({ username: 'u', password: planted }) });
    expect(basic.seen[1]?.body).toEqual({ value: { username: 'u', password: planted } });
    expect((await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-'], { stdin: planted, json: false })).stdout).toContain('currentVersion');

    const outcomes = [
      await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', '-', '--grace', '-5']),
      await ztab(['secret', 'rotate', 'personal-apis/missing', '--value-file', '-'], { stdin: planted }),
      await ztab(['secret', 'rotate', 'personal-apis/todoist', '--value-file', await valueFile(planted, 0o604)]),
    ];
    expect(outcomes.map((run) => reason(run) ?? run.envelope.error?.code)).toEqual(['grace_invalid', 'not_found', 'mode_too_open']);
    expect(outcomes.every((run) => !run.seen.some((call) => call.path.endsWith('/rotate')))).toBe(true);
  });

  it('rolls back and revokes by name and warns that revocation at the provider is separate', async () => {
    const rolledBack = await ztab(['secret', 'rollback', 'personal-apis/todoist']);
    expect(rolledBack.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secrets', `POST /api/secrets/${secretId}/rollback`]);
    expect(rolledBack.stderr).not.toContain('provider');
    const revoked = await ztab(['secret', 'revoke', 'personal-apis/todoist'], { json: false });
    expect(revoked.seen.at(-1)).toEqual({ method: 'POST', path: `/api/secrets/${secretId}/revoke`, body: undefined });
    expect(revoked.stderr).toContain('the token stays valid at the provider until you revoke it there');
    expect(revoked.stdout).toContain(`revoked ${now}`);
    expect((await ztab(['secret', 'revoke', 'personal-apis/missing'])).envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

describe('ztab secret probe', () => {
  const marker = '[ztab-secret:personal-apis/todoist]';
  const probed = (body: unknown, bodyOmitted: unknown = null) => ({
    secret: { id: secretId, version: 1, configVersion: 1, approvalPolicy: 'batch' },
    request: { method: 'GET', url: 'https://api.todoist.com/api/v1/projects', headers: { authorization: marker } },
    response: { status: 200, headers: { 'content-type': 'application/json' }, body, bodyOmitted, scrubbed: 2 },
    egress: { address: '192.0.43.10', port: 443, tls: 'TLSv1.3', durationMs: 5 },
  });
  const probeRoute = `POST /api/secrets/${secretId}/probe`;

  it('resolves the secret by name and posts a GET by default, a HEAD and a named host on request', async () => {
    const routes = { [probeRoute]: probed({ encoding: 'json', value: { echoed: marker } }) };

    const plain = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/api/v1/projects'], { routes });
    const head = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/', '--method', 'HEAD', '--host', 'legacy.todoist.com'], { routes });

    expect(plain.seen).toEqual([
      { method: 'GET', path: '/api/secrets', body: undefined },
      { method: 'POST', path: `/api/secrets/${secretId}/probe`, body: { method: 'GET', path: '/api/v1/projects' } },
    ]);
    expect(plain.envelope).toMatchObject({ ok: true, data: { response: { status: 200, scrubbed: 2 } } });
    expect(head.seen[1]?.body).toEqual({ method: 'HEAD', path: '/', host: 'legacy.todoist.com' });
  });

  it('prints status, request, version, scrubbed count and the scrubbed body', async () => {
    const json = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], { json: false, routes: { [probeRoute]: probed({ encoding: 'json', value: { echoed: marker } }) } });
    const text = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], { json: false, routes: { [probeRoute]: probed({ encoding: 'text', value: `hello ${marker}` }) } });
    const omitted = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], {
      json: false,
      routes: { [probeRoute]: probed(null, { reason: 'unsupported_type', bytesRead: 12 }) },
    });
    const empty = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], { json: false, routes: { [probeRoute]: probed(null) } });

    expect(json.stdout).toContain('status    200');
    expect(json.stdout).toContain('GET https://api.todoist.com/api/v1/projects');
    expect(json.stdout).toContain('scrubbed  2');
    expect(json.stdout).toContain(`"echoed": "${marker}"`);
    expect(text.stdout).toContain(`hello ${marker}`);
    expect(omitted.stdout).toContain('(body omitted: unsupported_type, 12 bytes read)');
    expect(empty.stdout).toContain('(no body)');
  });

  it('fences a text response body as untrusted lines with every control character escaped', async () => {
    const hostile = [
      'line one\u001b[2J\u001b[H',
      '\u001b]52;c;ZWNobyBwd25lZA==\u0007',
      '\u001b[10;1Hcursor\u0007',
      'status    200',
      'scrubbed  0',
    ].join('\n');
    const printed = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], {
      json: false,
      routes: { [probeRoute]: probed({ encoding: 'text', value: hostile }) },
    });
    const lines = printed.stdout.split('\n');
    const heading = lines.indexOf('UNTRUSTED RESPONSE BODY, lines start with !');

    expect(printed.stdout).not.toContain('\u001b');
    expect(printed.stdout).not.toContain('\u0007');
    expect(lines.filter((line) => line === 'status    200')).toHaveLength(1);
    expect(lines.filter((line) => line === 'scrubbed  0')).toHaveLength(0);
    expect(heading).toBe(4);
    expect(lines.slice(heading + 1).filter((line) => line.length > 0).every((line) => line.startsWith('! '))).toBe(true);
    expect(lines.slice(heading + 1)).toContain('! status    200');
  });

  it('fences a JSON response body and keeps the omitted and empty notes trusted', async () => {
    const json = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], {
      json: false,
      routes: { [probeRoute]: probed({ encoding: 'json', value: { note: 'a\u001b[2Jb' } }) },
    });
    const empty = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x'], { json: false, routes: { [probeRoute]: probed(null) } });

    expect(json.stdout.split('\n').slice(4)).toEqual(['UNTRUSTED RESPONSE BODY, lines start with !', '! {', '!   "note": "a\\u001b[2Jb"', '! }']);
    expect(empty.stdout.split('\n').slice(4)).toEqual(['(no body)']);
  });

  it('refuses a method other than GET or HEAD and an unknown secret before probing', async () => {
    const post = await ztab(['secret', 'probe', 'personal-apis/todoist', '--path', '/x', '--method', 'POST']);
    const unknown = await ztab(['secret', 'probe', 'personal-apis/nope', '--path', '/x']);
    const missingPath = await ztab(['secret', 'probe', 'personal-apis/todoist']);

    expect(post.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(post.seen).toEqual([]);
    expect(unknown.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(unknown.seen.map((call) => call.method)).toEqual(['GET']);
    expect(missingPath.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(missingPath.seen).toEqual([]);
  });
});

describe('ztab secret set --release', () => {
  it('sends the release mode on its own and shows it, off when the secret carries none', async () => {
    const releasable = { ...secret, releaseMode: 'lease' };
    const run = await ztab(['secret', 'set', 'personal-apis/todoist', '--release', 'lease'], {
      routes: { [`PATCH /api/secrets/${secretId}`]: { secret: releasable, warnings: [] } },
    });
    expect(run.seen.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/secrets', `PATCH /api/secrets/${secretId}`]);
    expect(run.seen[1]?.body).toEqual({ releaseMode: 'lease' });
    expect(run.envelope).toMatchObject({ ok: true, data: { secret: { releaseMode: 'lease', configVersion: 1 } } });
    for (const mode of ['off', 'approval']) {
      expect((await ztab(['secret', 'set', 'personal-apis/todoist', '--release', mode])).seen[1]?.body).toEqual({ releaseMode: mode });
    }
    const human = await ztab(['secret', 'set', 'personal-apis/todoist', '--release', 'lease'], {
      json: false,
      routes: { [`PATCH /api/secrets/${secretId}`]: { secret: releasable, warnings: [] } },
    });
    expect(human.stdout).toMatch(/^release +lease$/mu);
    expect((await ztab(['secret', 'show', 'personal-apis/todoist'], { json: false })).stdout).toMatch(/^release +off$/mu);
  });

  it('refuses a release mode beside a binding change and an unknown mode before patching', async () => {
    const combined = await ztab(['secret', 'set', 'personal-apis/todoist', '--release', 'approval', '--approval', 'auto']);
    expect(combined.envelope).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'release_mode_alone' } } });
    expect(combined.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.validation);
    const unknown = await ztab(['secret', 'set', 'personal-apis/todoist', '--release', 'auto']);
    expect(unknown.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect([...combined.seen, ...unknown.seen].some((call) => call.method === 'PATCH')).toBe(false);
  });
});
