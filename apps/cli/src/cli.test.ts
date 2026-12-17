import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { z } from 'zod';

import { cliSurface, ownerTokenDirectoryCheck, runCli as runCliCommand, type RunCliOptions } from './cli.js';

const tempDirs: string[] = [];
const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(prefix);
  tempDirs.push(dir);
  return dir;
};

const ownerTokenForTests = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

const commandIncludes = (argv: readonly string[], first: string, second?: string): boolean => {
  const index = argv.indexOf(first);
  if (index < 0) return false;
  return second === undefined || argv[index + 1] === second;
};

const runCli = async (argv: readonly string[], options: RunCliOptions = {}): Promise<void> => {
  const env = options.env ?? {};
  if (Object.prototype.hasOwnProperty.call(env, 'ZTAB_OWNER_TOKEN_FILE') || commandIncludes(argv, 'owner', 'init')) {
    await runCliCommand(argv, options);
    return;
  }
  const dir = await tempDir(join(tmpdir(), 'ztab-cli-owner-'));
  const tokenFile = join(dir, 'owner-token');
  await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
  await runCliCommand(argv, { ...options, env: { ...env, ZTAB_OWNER_TOKEN_FILE: tokenFile } });
};

const ownerHealthEnvelope = {
  ok: true,
  data: {
    status: 'ok',
    database: 'up',
    ownerAllowRemote: false,
    ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
    auditAnchor: 'configured',
    killSwitch: 'off',
    retentionDays: 0,
    sweepIntervalSeconds: null,
    warnings: [],
    providerAdapter: 'real',
    providerAdapters: { gmail: 'real', drive: 'real' },
    ownerAuth: 'initialised',
    globalLimiter: 'shared',
    version: '0.1.0',
    sha: 'local',
  },
};

const healthEnvelope = { ok: true, data: { sha: 'local', brokerSha: null, migrationsHead: null, database: 'up', broker: 'down', lastVerifiedBackupAt: null } };
const doctorHealth = (url: string, version = '0.1.0', ownerAuth = 'initialised') => url.endsWith('/api/owner/whoami')
  ? { ok: true, data: { actor: 'anonymous', ownerAuth } }
  : { ok: true, data: { status: 'ok', sha: 'local', version } };

it.each(['https://redirect.invalid', 'not a URL'])('pins the in-image owner target despite ZTAB_SERVER=%s and --server', async (server) => {
  const fetchImpl = vi.fn<typeof fetch>(() => Promise.resolve(Response.json(healthEnvelope)));
  await runCliCommand(['node', 'ztab', '--json', '--server', 'https://flag.invalid', 'health'], {
    ownerListener: true,
    env: { ZTAB_SERVER: server, ZTAB_HOST: '192.0.2.1', ZTAB_PORT: '49399' },
    fetchImpl,
  });
  expect(fetchImpl).toHaveBeenCalledWith('http://127.0.0.1:47311/api/health', expect.objectContaining({ redirect: 'error' }));
});

const catalogEnvelope = {
  ok: true,
  data: [],
};

const auditVerifyEnvelope = {
  ok: true,
  data: { seq: 4, hash: 'audit-head' },
};

const backup = {
  directory: '/tmp/ztab-backups/ztab-backup-2026-09-22T08-00-00-000Z',
  manifest: {
    format: 'ztab-backup/1',
    createdAt: '2026-09-22T08:00:00.000Z',
    appVersion: '0.1.0',
    commit: 'local',
    dbDriver: 'pglite',
    archiveFile: 'pgdata.tar.gz',
    archiveSha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    archiveBytes: 12,
    auditHead: { seq: 7, hash: 'audit-head' },
    migrationsHead: 'migration-head',
    masterKeyKid: 'kid',
    anchorFile: 'audit.anchor',
    anchorSha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  },
};

const backupCreateEnvelope = {
  ok: true,
  data: backup,
};

const backupListEnvelope = {
  ok: true,
  data: { backups: [backup] },
};

const credentialIssueEnvelope = {
  ok: true,
  data: {
    credential: {
      id: '00000000-0000-4000-8000-000000000002',
      name: 'reader',
      connectionId: '00000000-0000-4000-8000-000000000001',
      executionMode: 'approval',
      grants: [{ operationId: 'gmail.messages.list', constraints: {} }],
      expiresAt: null,
      rateLimit: {
        requestsPerMinute: 600,
        googleCallsPerMinute: 1200,
        googleCallsPerDay: 20000,
      },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: '2026-09-22T08:00:00.000Z',
      lastUsedAt: '2026-09-22T08:00:00.000Z',
    },
    token: 'ztab_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
    warnings: [
      {
        operationId: 'gmail.messages.list',
        path: 'q',
        reason: 'absence_widens_without_required',
        message: 'q constrained but not required; an input omitting q lists the whole mailbox',
      },
    ],
  },
};

const ownerInitEnvelope = {
  ok: true,
  data: {
    ownerToken: 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
  },
};

const ownerRotateEnvelope = {
  ok: true,
  data: {
    ownerToken: 'ztabo_00000000-0000-4000-8000-000000000003_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  },
};

const project = {
  id: '00000000-0000-4000-8000-000000000010',
  name: 'batch',
  credentialId: '00000000-0000-4000-8000-000000000002',
  connectionId: '00000000-0000-4000-8000-000000000001',
  status: 'draft',
  note: null,
  createdAt: '2026-09-22T08:00:00.000Z',
  submittedAt: null,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: null,
  projectHash: null,
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
};

const operation = {
  id: '00000000-0000-4000-8000-000000000011',
  projectId: project.id,
  sequence: null,
  operationId: 'gmail.messages.modify',
  kind: 'write',
  clientRef: 'item-1',
  input: { id: 'message-1' },
  inputHash: 'hash',
  status: 'proposed',
  preState: null,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: '2026-09-22T08:00:00.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
};

const projectEnvelope = {
  ok: true,
  data: { project, operations: [] },
};

const projectsListEnvelope = {
  ok: true,
  data: [{ ...project, secretCall: null }],
};

const proposeEnvelope = {
  ok: true,
  data: { records: [operation], created: true },
};

const submitEnvelope = {
  ok: true,
  data: { project: { ...project, status: 'submitted' }, operations: [operation], executorEnqueued: false },
};

const nonEmptyCatalogEnvelope = {
  ok: true,
  data: [
    {
      id: 'gmail.labels.list',
      provider: 'gmail',
      version: '1',
      title: 'List labels',
      scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
      kind: 'read',
      readOnly: true,
      idempotent: true,
      riskClass: 'low',
      custody: 'google',
      constrainable: [],
    },
  ],
};

const inputUrl = (input: RequestInfo | URL): string =>
  typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

const jsonFetch = (payload: unknown, status = 200): typeof fetch =>
  vi.fn(() => Promise.resolve(new Response(JSON.stringify(payload), { status })));

const withoutActor = (value: unknown): unknown => {
  const parsed = z.looseObject({ actor: z.enum(['agent', 'owner', 'anonymous']).optional() }).safeParse(value);
  if (!parsed.success || parsed.data.actor === undefined) return value;
  const rest = { ...parsed.data };
  delete rest.actor;
  return rest;
};

const parseCliJson = (value: unknown): unknown => withoutActor(JSON.parse(String(value)));

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

it('does not reflect rejected command arguments into validation envelopes', async () => {
  const log = vi.spyOn(console, 'log').mockImplementation(() => {});
  const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

  await runCli(['node', 'ztab', '--json', 'health', ownerToken], { env: {} });

  const emitted = String(log.mock.calls[0]?.[0]);
  expect(JSON.parse(emitted)).toMatchObject({
    ok: false,
    error: { code: 'validation', message: 'Invalid command invocation' },
  });
  expect(emitted).not.toContain(ownerToken);
  expect(process.exitCode).toBe(2);
});

it('rethrows non-commander errors from command execution', async () => {
  vi.spyOn(console, 'log').mockImplementation(() => {
    throw new Error('log failed');
  });

  await expect(
    runCliCommand(['node', 'ztab', '--json', 'health'], {
      env: {},
      fetchImpl: jsonFetch(healthEnvelope),
    }),
  ).rejects.toThrow('log failed');
});

describe('ztab ws send', () => {
  it.each([
    '',
    '{',
    '{"type":"get_states"}',
    '{"id":null,"type":"get_states"}',
    '{"id":"1","type":"get_states"}',
    '{"id":1.5,"type":"get_states"}',
    '[{"id":1,"type":"get_states"}]',
    '{"id":1,"type":"auth"}',
  ])('reports an invalid --message (%j) with exit code 2 before discovery', async (message) => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = vi.fn<typeof fetch>();
    await runCli(['node', 'ztab', '--json', '--server', 'http://127.0.0.1:49399', 'ws', 'send', '--secret', 'apis/ha', '--message', message], { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(String(log.mock.calls[0]?.[0])).toContain('integer id');
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab health', () => {
  it('prints one envelope and exits 0 in --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'health'], { env: {}, fetchImpl: jsonFetch(healthEnvelope) });

    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(healthEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('prints a human line outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'health'], { env: {}, fetchImpl: jsonFetch(healthEnvelope) });

    expect(log).toHaveBeenCalledWith(
      [
        'database              up',
        'broker                down',
        'sha                   local',
        'brokerSha             unknown',
        'migrationsHead        unknown',
        'lastVerifiedBackupAt  none',
      ].join('\n'),
    );
  });

  it('prints owner health warnings outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'owner', 'health'], {
      env: {},
      fetchImpl: jsonFetch({
        ok: true,
        data: {
          ...ownerHealthEnvelope.data,
          ownerAllowRemote: true,
          ownerAuth: 'not_initialised',
          providerAdapter: 'fake',
          providerAdapters: { gmail: 'real', drive: 'fake' },
          warnings: ['ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from non-loopback peers'],
        },
      }),
    });

    expect(String(log.mock.calls[0]?.[0])).toContain(
      'WARNING       ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from non-loopback peers',
    );
    expect(String(log.mock.calls[0]?.[0])).toContain('ownerAuth     not_initialised');
    expect(String(log.mock.calls[0]?.[0])).toContain('WARNING       drive runs against the in-memory fake; no Google account is touched');
    expect(String(log.mock.calls[0]?.[0])).toContain('driveAdapter  fake');
  });

  it('maps rate limiting to exit code 24', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'health'], {
      env: {},
      fetchImpl: jsonFetch({ ok: false, error: { code: 'rate_limited', message: 'slow down' } }, 429),
    });

    expect(process.exitCode).toBe(24);
  });

  it('targets the API URL from the environment and sends the bearer token', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    let seenHeaders: HeadersInit | undefined;
    const fetchImpl: typeof fetch = (input, init) => {
      seenInput = inputUrl(input);
      seenHeaders = init?.headers;
      return Promise.resolve(new Response(JSON.stringify(healthEnvelope)));
    };
    await runCli(['node', 'ztab', '--json', 'health'], {
      env: { ZTAB_SERVER: 'http://bridge.test', ZTAB_TOKEN: 'secret' },
      fetchImpl,
    });

    expect(seenInput).toBe('http://bridge.test/api/health');
    expect(seenHeaders).toEqual({ authorization: 'Bearer secret' });
  });

  it('keeps the path of a server URL hosted under a base path', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(healthEnvelope)));
    };
    await runCli(['node', 'ztab', '--json', 'health'], {
      env: { ZTAB_SERVER: 'https://bridge.test/ztab' },
      fetchImpl,
    });

    expect(seen).toEqual(['https://bridge.test/ztab/api/health']);
    expect(process.exitCode).toBe(0);
  });

  it('reads the bearer from --token-file and never warns about the process list', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const warn = vi.spyOn(console, 'error').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-token-'));
    const tokenFile = join(dir, 'token');
    let seenHeaders: HeadersInit | undefined;
    const fetchImpl: typeof fetch = (_input, init) => {
      seenHeaders = init?.headers;
      return Promise.resolve(new Response(JSON.stringify(healthEnvelope)));
    };
    try {
      await writeFile(tokenFile, '  file-secret\n');
      await runCli(['node', 'ztab', '--json', '--token-file', tokenFile, 'health'], {
        env: { ZTAB_SERVER: 'http://bridge.test', ZTAB_TOKEN: 'env-secret' },
        fetchImpl,
      });

      expect(seenHeaders).toEqual({ authorization: 'Bearer file-secret' });
      expect(warn).not.toHaveBeenCalled();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  describe('doctor', () => {
    it('reports a directory owned by another non-root uid with a usable remedy', () => {
      expect(ownerTokenDirectoryCheck({ mode: 0o755, uid: 501 }, 502, '/other-owner')).toMatchObject({
        status: 'warn',
        message: 'owner token file directory is owned by another uid',
        remedy: 'move the token file into a directory you own (chmod 700)',
      });
    });
    const doctorEnvelope = {
      ok: true,
      data: {
        checks: [
          { id: 'oauth.client', status: 'warn', message: 'GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET is unset' },
          { id: 'backups', status: 'warn', message: 'ZTAB_BACKUP_DIR is unset' },
        ],
        worst: 'warn',
        serverUid: typeof process.getuid === 'function' ? process.getuid() : 501,
      },
    };

    const doctorFetch = (): typeof fetch =>
      vi.fn((input: RequestInfo | URL) => {
        const url = inputUrl(input);
        return Promise.resolve(new Response(JSON.stringify(url.endsWith('/api/owner/doctor') ? doctorEnvelope : doctorHealth(url))));
      });

    it.each([
      [0o777, 'warn'],
      [0o700, 'ok'],
    ] satisfies ReadonlyArray<readonly [number, string]>)(
      'checks the owner token directory at mode %s',
      async (mode, status) => {
        const dir = await tempDir(join(tmpdir(), 'ztab-doctor-parent-'));
        const tokenFile = join(dir, 'owner-token');
        try {
          await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
          await chmod(dir, mode);
          const log = vi.spyOn(console, 'log').mockImplementation(() => {});
          await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
            env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
            fetchImpl: doctorFetch(),
          });
          const serialized = JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]));
          expect(serialized).toContain(`"id":"owner.token_file","status":"${status}"`);
          if (status === 'warn') {
            expect(serialized).toContain('owner token file directory is writable by other uids');
            expect(serialized).toContain(`chmod 700 ${dir}`);
          }
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      },
    );

    it('keeps a missing owner token file as a failure', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-parent-'));
      try {
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
          env: { ZTAB_OWNER_TOKEN_FILE: join(dir, 'missing-token') },
          fetchImpl: doctorFetch(),
        });
        expect(JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]))).toContain('"id":"owner.token_file","status":"fail"');
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it.each([
      ['unset', {}, 'warn'],
      ['missing', { ZTAB_OWNER_TOKEN_FILE: '/tmp/ztab-missing-owner-token' }, 'fail'],
    ] satisfies ReadonlyArray<readonly [string, NodeJS.ProcessEnv, string]>)(
      'checks owner.token_file when it is %s',
      async (_name, env, status) => {
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], { env, fetchImpl: doctorFetch() });
        const output = parseCliJson(log.mock.calls[0]?.[0]);
        const serialized = JSON.stringify(output);
        expect(serialized).toContain('"id":"owner.token_file"');
        expect(serialized).toContain(`"status":"${status}"`);
      },
    );

    it.each([
      ['server uid owns token file', {}, 'owner token file is owned by the server uid'],
      ['agent token is configured', { ZTAB_TOKEN: 'ztab_agent_token' }, 'agent token configured in the same environment as the owner token'],
    ] satisfies ReadonlyArray<readonly [string, NodeJS.ProcessEnv, string]>)(
      'warns for owner.token_isolation when %s',
      async (_name, extraEnv, message) => {
        const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
        try {
          const tokenFile = join(dir, 'owner-token');
          await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
          const log = vi.spyOn(console, 'log').mockImplementation(() => {});
          await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
            env: { ...extraEnv, ZTAB_OWNER_TOKEN_FILE: tokenFile },
            fetchImpl: doctorFetch(),
          });
          const serialized = JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]));
          expect(serialized).toContain('"id":"owner.token_isolation"');
          expect(serialized).toContain('"status":"warn"');
          expect(serialized).toContain(message);
          expect(serialized).toContain('SR-23');
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      },
    );

    it('exits 33 in strict mode when any check warns', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenFile = join(dir, 'owner-token');
        await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor', '--strict'], {
          env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
          fetchImpl: doctorFetch(),
        });
        expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
          ok: false,
          error: { code: 'preflight_failed', details: { worst: 'warn' } },
        });
        expect(process.exitCode).toBe(33);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('fails for an unreachable server and a permissive owner token file', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenFile = join(dir, 'owner-token');
        await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
        await chmod(tokenFile, 0o644);
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
          env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
          fetchImpl: jsonFetch({ ok: false, error: { code: 'unavailable', message: 'server down' } }, 503),
        });
        const serialized = JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]));
        expect(serialized).toContain('"code":"preflight_failed"');
        expect(serialized).toContain('"worst":"fail"');
        expect(serialized).toContain('"id":"server.reachable"');
        expect(serialized).toContain('"id":"owner.token_file"');
        expect(serialized).toContain('"status":"fail"');
        expect(process.exitCode).toBe(33);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('warns when the CLI and server versions differ', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenFile = join(dir, 'owner-token');
        await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
          env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
          fetchImpl: vi.fn((input: RequestInfo | URL) => {
            const url = inputUrl(input);
            const health = doctorHealth(url, '9.9.9');
            const server = { ok: true, data: { checks: [], worst: 'ok', serverUid: null } };
            return Promise.resolve(new Response(JSON.stringify(url.endsWith('/api/owner/doctor') ? server : health)));
          }),
        });
        const serialized = JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]));
        expect(serialized).toContain('"id":"version.match"');
        expect(serialized).toContain('"status":"warn"');
        expect(serialized).toContain('CLI 0.1.0 differs from server 9.9.9');
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('keeps local checks and reports a failed owner doctor call as a server.checks failure', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenFile = join(dir, 'owner-token');
        await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
          env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
          fetchImpl: vi.fn((input: RequestInfo | URL) => {
            const url = inputUrl(input);
            const failed = { ok: false, error: { code: 'unauthorized', message: 'Owner token is not valid' } };
            return Promise.resolve(new Response(JSON.stringify(url.endsWith('/api/owner/doctor') ? failed : doctorHealth(url)), { status: url.endsWith('/api/owner/doctor') ? 401 : 200 }));
          }),
        });
        const output = parseCliJson(log.mock.calls[0]?.[0]);
        expect(output).toMatchObject({ ok: false, error: { code: 'preflight_failed', details: { worst: 'fail' } } });
        const serialized = JSON.stringify(output);
        expect(serialized).toContain('"id":"server.reachable","status":"ok"');
        expect(serialized).toContain('"id":"owner.token_isolation"');
        expect(serialized).toContain('"id":"server.checks","status":"fail","message":"owner server checks unavailable: unauthorized: Owner token is not valid"');
        expect(serialized).not.toContain(ownerTokenForTests);
        expect(process.exitCode).toBe(33);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('emits one doctor envelope when an owner token is configured and the server is unreachable', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenFile = join(dir, 'owner-token');
        await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        const fetchImpl = vi.fn(() => Promise.reject(new TypeError('fetch failed')));
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], { env: { ZTAB_OWNER_TOKEN_FILE: tokenFile }, fetchImpl });
        const output = parseCliJson(log.mock.calls[0]?.[0]);
        expect(output).toMatchObject({ ok: false, error: { code: 'preflight_failed', details: { worst: 'fail' } } });
        const serialized = JSON.stringify(output);
        expect(serialized).toContain('"id":"server.reachable","status":"fail"');
        expect(serialized).toContain('"id":"owner.token_file","status":"ok"');
        expect(serialized).toContain('"id":"owner.token_isolation"');
        expect(fetchImpl).toHaveBeenCalledTimes(1);
        expect(process.exitCode).toBe(33);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('keeps owner.token_isolation when the owner token file cannot be read', async () => {
      const dir = await tempDir(join(tmpdir(), 'ztab-doctor-'));
      try {
        const tokenDirectory = join(dir, 'owner-token');
        await mkdir(tokenDirectory, { mode: 0o700 });
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
          env: { ZTAB_OWNER_TOKEN_FILE: tokenDirectory, ZTAB_TOKEN: 'ztab_agent_token' },
          fetchImpl: doctorFetch(),
        });
        const serialized = JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]));
        expect(serialized).toContain('"id":"owner.token_isolation","status":"warn"');
        expect(serialized).toContain('"id":"server.checks","status":"fail","message":"owner server checks unavailable: validation: Could not read owner token file"');
        expect(process.exitCode).toBe(33);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    it('prints a human doctor table with remedies', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', 'doctor'], { env: {}, fetchImpl: doctorFetch() });
      expect(String(log.mock.calls[0]?.[0])).toContain('owner.token_file');
      expect(String(log.mock.calls[0]?.[0])).toContain('remedy: set ZTAB_OWNER_TOKEN_FILE or pass --owner-token-file');
    });

    it('keeps the human checks table when doctor fails against an unreachable server', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      const error = vi.spyOn(console, 'error').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', 'doctor'], { env: {}, fetchImpl: () => Promise.reject(new Error('ECONNREFUSED')) });

      expect(String(log.mock.calls[0]?.[0])).toContain('server.reachable');
      expect(String(log.mock.calls[0]?.[0])).toContain('fail  Network error calling /api/health/live  remedy: start the bridge server');
      expect(error.mock.calls.map((call) => String(call[0]))).toContain('error(preflight_failed): Preflight checks failed');
      expect(process.exitCode).toBe(33);
    });

    it('warns rather than recommending owner init on the agent listener', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
        env: {},
        fetchImpl: (input) => {
          const url = inputUrl(input);
          return Promise.resolve(url.endsWith('/api/owner/whoami')
            ? Response.json({ ok: false, error: { code: 'not_found', message: 'Not found' } }, { status: 404 })
            : Response.json(doctorHealth(url)));
        },
      });
      const report = z.object({ ok: z.literal(true), data: z.object({ checks: z.array(z.looseObject({ id: z.string() })), worst: z.literal('warn') }) })
        .parse(parseCliJson(log.mock.calls[0]?.[0]));
      expect(report.data.checks.find(({ id }) => id === 'owner.initialised')).toEqual({
        id: 'owner.initialised', status: 'warn', message: 'owner state is visible only on the owner listener',
      });
      expect(process.exitCode).toBe(0);
    });

    it('fails owner.initialised with the init remedy before the owner exists', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', '--json', 'doctor'], {
        env: {},
        fetchImpl: (input) => Promise.resolve(Response.json(doctorHealth(inputUrl(input), '0.1.0', 'not_initialised'))),
      });

      expect(JSON.stringify(parseCliJson(log.mock.calls[0]?.[0]))).toContain(
        '"id":"owner.initialised","status":"fail","message":"owner authentication is not initialised","remedy":"ztab owner init --setup-code-file <path>"',
      );
      expect(process.exitCode).toBe(33);
    });
  });

  describe('error details for self-correction', () => {
    it('names the missing required option and the unknown option', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', '--json', 'project', 'create'], { env: {} });
      await runCliCommand(['node', 'ztab', '--json', 'project', 'list', '--bogus-flag'], { env: {} });

      const details = (call: number) =>
        z
          .object({ ok: z.literal(false), error: z.object({ code: z.literal('validation'), details: z.object({ commanderCode: z.string(), message: z.string() }) }) })
          .parse(parseCliJson(log.mock.calls[call]?.[0])).error.details;
      expect(details(0).commanderCode).toBe('commander.missingMandatoryOptionValue');
      expect(details(0).message).toContain('--name');
      expect(details(1).commanderCode).toBe('commander.unknownOption');
      expect(details(1).message).toBe("error: unknown option '--[redacted]'");
      expect(process.exitCode).toBe(2);
    });

    it('redacts token-shaped values from commander messages', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', '--json', 'health', `--tokn=${ownerTokenForTests}`], { env: {} });

      expect(log.mock.calls.map((call) => String(call[0])).join('\n')).not.toContain(ownerTokenForTests);
      expect(z.object({ error: z.object({ details: z.object({ message: z.string() }) }) }).parse(parseCliJson(log.mock.calls[0]?.[0])).error.details.message).toContain('[redacted]');
    });

    it('reports the token-file path and errno without its contents', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCliCommand(['node', 'ztab', '--json', '--token-file', '/tmp/ztab-missing-agent-token', 'project', 'list'], { env: {} });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Could not read token file', details: { path: '/tmp/ztab-missing-agent-token', reason: 'ENOENT' } },
      });
    });

    it('suggests --as-owner when an either-principal command runs anonymously next to an owner token file', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      const refused = { ok: false, error: { code: 'unauthorized', message: 'Owner authentication required', details: { reason: 'owner_auth_required' } } };
      await runCli(['node', 'ztab', '--json', 'project', 'list'], { env: {}, fetchImpl: jsonFetch(refused, 401) });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required', remedy: 'pass --as-owner to use the configured owner token file' } },
      });
    });

    it('never sends the owner token for an agent-only command when ZTAB_TOKEN is unset', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      let seenHeaders: HeadersInit | undefined;
      const fetchImpl: typeof fetch = (_input, init) => {
        seenHeaders = init?.headers;
        return Promise.resolve(
          new Response(JSON.stringify({ ok: false, error: { code: 'unauthorized', message: 'Authentication required' } }), { status: 401 }),
        );
      };
      await runCli(['node', 'ztab', '--json', 'project', 'create', '--name', 'batch'], { env: {}, fetchImpl });

      expect(seenHeaders).toEqual({ 'content-type': 'application/json' });
      expect(z.looseObject({ actor: z.string() }).parse(JSON.parse(String(log.mock.calls[0]?.[0])))).toMatchObject({ actor: 'anonymous' });
    });

    it('prints the reachability remedy for a down server in human mode', async () => {
      vi.spyOn(console, 'log').mockImplementation(() => {});
      const error = vi.spyOn(console, 'error').mockImplementation(() => {});
      await runCli(['node', 'ztab', '--server', 'http://127.0.0.1:47399', 'health'], { env: {}, fetchImpl: () => Promise.reject(new Error('down')) });

      expect(error.mock.calls.map((call) => String(call[0]))).toEqual([
        'error(internal): Network error calling /api/health',
        'reason: bridge_unreachable',
        'remedy: check that the bridge is running at http://127.0.0.1:47399',
      ]);
    });
  });

  it('warns on stderr when the bearer arrives through --token', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const warn = vi.spyOn(console, 'error').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', '--token', 'argv-secret', 'health'], {
      env: { ZTAB_SERVER: 'http://bridge.test' },
      fetchImpl: jsonFetch(healthEnvelope),
    });

    expect(warn).toHaveBeenCalledWith(
      'warning: --token exposes the bearer in the process list; use ZTAB_TOKEN or --token-file',
    );
  });

  it('prefers --server over the environment', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    const fetchImpl: typeof fetch = (input) => {
      seenInput = inputUrl(input);
      return Promise.resolve(new Response(JSON.stringify(healthEnvelope)));
    };
    await runCli(['node', 'ztab', '--json', '--server', 'http://flag.test', 'health'], {
      env: { ZTAB_SERVER: 'http://bridge.test' },
      fetchImpl,
    });

    expect(seenInput).toBe('http://flag.test/api/health');
  });

  it('refuses an invalid environment with a validation envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'health'], { env: { ZTAB_SERVER: 'nope' } });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses an invalid --server with a validation envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', '--server', 'nope', 'health'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses an unknown command with exit code 2', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'nope'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses a missing command with one JSON envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json'], { env: {} });

    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses an unknown command with one JSON envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'definitely-not-a-command'], { env: {} });

    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('shows help when a human omits the command', async () => {
    const write = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    await runCli(['node', 'ztab'], { env: {} });

    expect(String(write.mock.calls[0]?.[0])).toContain('Usage: ztab');
    expect(process.exitCode).toBe(0);
  });

  it('exits cleanly on --version', async () => {
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    await runCli(['node', 'ztab', '--version'], { env: {} });

    expect(process.exitCode).toBe(0);
  });
});

describe('ztab owner init', () => {
  it('creates a private token file before exchanging the setup code', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-init-'));
    const setupCodeFile = join(dir, 'setup-code');
    const tokenFile = join(dir, 'tokens', 'owner-token');
    const calls: Array<{ url: string; headers: HeadersInit | undefined; body: unknown }> = [];
    const fetchImpl: typeof fetch = (input, init) => {
      calls.push({
        url: inputUrl(input),
        headers: init?.headers,
        body: z.unknown().parse(JSON.parse(z.string().parse(init?.body))),
      });
      return Promise.resolve(new Response(JSON.stringify(ownerInitEnvelope)));
    };

    try {
      await writeFile(setupCodeFile, 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n');
      await runCli(
        ['node', 'ztab', '--server', 'http://bridge.test', 'owner', 'init', '--setup-code-file', setupCodeFile, '--owner-token-file', tokenFile],
        { env: { ZTAB_TOKEN: 'agent-token' }, fetchImpl },
      );

      expect(log).toHaveBeenCalledWith(tokenFile);
      expect(await readFile(tokenFile, 'utf8')).toBe(`${ownerInitEnvelope.data.ownerToken}\n`);
      expect((await stat(tokenFile)).mode & 0o777).toBe(0o600);
      expect((await stat(join(dir, 'tokens'))).mode & 0o777).toBe(0o700);
      expect(calls).toEqual([
        {
          url: 'http://bridge.test/api/owner/init',
          headers: { 'content-type': 'application/json' },
          body: { setupCode: 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12' },
        },
      ]);
      expect(process.exitCode).toBe(0);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps the issued init token in a recovery file when the final path cannot be replaced', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-init-recovery-'));
    const setupCodeFile = join(dir, 'setup-code');
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl: typeof fetch = async () => {
      await rm(tokenFile, { force: true });
      await mkdir(tokenFile);
      await writeFile(join(tokenFile, 'x'), 'occupied');
      return new Response(JSON.stringify(ownerInitEnvelope));
    };

    try {
      await writeFile(setupCodeFile, 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n');
      await runCli(
        ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', setupCodeFile, '--owner-token-file', tokenFile],
        { env: {}, fetchImpl },
      );

      const envelope = z
        .object({
          ok: z.literal(false),
          error: z.object({
            code: z.literal('internal'),
            details: z.object({
              reason: z.literal('owner_token_not_moved'),
              recoveryPath: z.string(),
            }),
          }),
        })
        .parse(parseCliJson(log.mock.calls[0]?.[0]));
      const recoveryPath = envelope.error.details.recoveryPath;
      expect(await readFile(recoveryPath, 'utf8')).toBe(`${ownerInitEnvelope.data.ownerToken}\n`);
      expect((await stat(recoveryPath)).mode & 0o777).toBe(0o600);
      expect(String(log.mock.calls[0]?.[0])).not.toContain(ownerInitEnvelope.data.ownerToken);
      expect(process.exitCode).toBe(10);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('explains that a consumed setup-code file is gone after a successful init', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-init-rerun-'));
    const setupCodeFile = join(dir, 'owner-setup-code');
    try {
      await runCli(
        ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', setupCodeFile, '--owner-token-file', join(dir, 'owner-token')],
        { env: {}, fetchImpl: jsonFetch(ownerInitEnvelope) },
      );

      const output = parseCliJson(log.mock.calls[0]?.[0]);
      expect(output).toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Could not read input file', details: { path: setupCodeFile, reason: 'ENOENT' } },
      });
      expect(z.object({ error: z.object({ details: z.object({ remedy: z.string() }) }) }).parse(output).error.details.remedy).toContain(
        'deletes the setup-code file after a successful owner init',
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('uses ZTAB_OWNER_TOKEN_FILE and reads the setup code from stdin', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-stdin-'));
    const tokenFile = join(dir, 'owner-token');
    const originalStdin = process.stdin;
    let seenBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(ownerInitEnvelope)));
    };

    try {
      Object.defineProperty(process, 'stdin', {
        configurable: true,
        value: Readable.from(['ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n']),
      });
      await runCli(['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', '-'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({ ok: true, data: { path: tokenFile } });
      expect(seenBody).toEqual({ setupCode: 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12' });
      expect(await readFile(tokenFile, 'utf8')).toBe(`${ownerInitEnvelope.data.ownerToken}\n`);
    } finally {
      Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('requires an explicit owner token file', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-missing-'));
    const setupCodeFile = join(dir, 'setup-code');
    try {
      await writeFile(setupCodeFile, 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n');
      await runCli(['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', setupCodeFile], { env: {} });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_token_missing' } },
      });
      expect(process.exitCode).toBe(3);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('surfaces invalid CLI configuration before reserving a token file', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = vi.fn<typeof fetch>();

    await runCli(['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', '-', '--owner-token-file', '/tmp/ztab-owner-token'], {
      env: { ZTAB_SERVER: 'not-a-url' },
      fetchImpl,
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(2);
  });

  it('refuses a pre-existing owner token file before calling the server', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-existing-'));
    const setupCodeFile = join(dir, 'setup-code');
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl = vi.fn<typeof fetch>();
    try {
      await writeFile(setupCodeFile, 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n');
      await writeFile(tokenFile, 'already here');
      await runCli(
        ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', setupCodeFile, '--owner-token-file', tokenFile],
        { env: {}, fetchImpl },
      );

      const envelope = z
        .object({
          ok: z.literal(false),
          error: z.object({
            code: z.literal('conflict'),
            details: z.object({ remedy: z.string() }),
          }),
        })
        .parse(parseCliJson(log.mock.calls[0]?.[0]));
      expect(envelope.error.details.remedy).toContain('--owner-token-file');
      expect(fetchImpl).not.toHaveBeenCalled();
      expect(await readFile(tokenFile, 'utf8')).toBe('already here');
      expect(process.exitCode).toBe(6);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('reports token file reservation failures without calling the server', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = vi.fn<typeof fetch>();

    await runCli(['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', '-', '--owner-token-file', 'bad\u0000path'], {
      env: {},
      fetchImpl,
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(10);
  });

  it('removes the reserved token file when the setup-code file cannot be read', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-missing-code-'));
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl = vi.fn<typeof fetch>();
    try {
      await runCli(
        ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', join(dir, 'missing-code'), '--owner-token-file', tokenFile],
        { env: {}, fetchImpl },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
      await expect(stat(tokenFile)).rejects.toMatchObject({ code: 'ENOENT' });
      expect(fetchImpl).not.toHaveBeenCalled();
      expect(process.exitCode).toBe(2);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('removes the reserved token file when setup-code exchange fails', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-bad-code-'));
    const setupCodeFile = join(dir, 'setup-code');
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl: typeof fetch = () =>
      Promise.resolve(new Response(JSON.stringify({ ok: false, error: { code: 'unauthorized', message: 'Invalid setup code' } }), { status: 401 }));
    try {
      await writeFile(setupCodeFile, 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12\n');
      await runCli(
        ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', setupCodeFile, '--owner-token-file', tokenFile],
        { env: {}, fetchImpl },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'unauthorized' } });
      await expect(stat(tokenFile)).rejects.toMatchObject({ code: 'ENOENT' });
      expect(process.exitCode).toBe(3);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not accept the setup code as a positional argument', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = vi.fn<typeof fetch>();
    const setupCode = 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

    await runCli(
      ['node', 'ztab', '--json', 'owner', 'init', '--setup-code-file', '-', '--owner-token-file', '/tmp/ztab-owner-token', setupCode],
      { env: {}, fetchImpl },
    );

    const emitted = String(log.mock.calls[0]?.[0]);
    expect(JSON.parse(emitted)).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(emitted).not.toContain(setupCode);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(2);
  });

  it('rotates the owner token and atomically replaces the token file', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-rotate-'));
    const tokenFile = join(dir, 'owner-token');
    const calls: Array<{ url: string; authorization: string | null }> = [];
    const fetchImpl: typeof fetch = (input, init) => {
      calls.push({ url: inputUrl(input), authorization: new Headers(init?.headers).get('authorization') });
      return Promise.resolve(new Response(JSON.stringify(ownerRotateEnvelope)));
    };
    try {
      await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
      await runCliCommand(['node', 'ztab', '--json', '--server', 'http://bridge.test', 'owner', 'rotate'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({ ok: true, data: { path: tokenFile } });
      expect(await readFile(tokenFile, 'utf8')).toBe(`${ownerRotateEnvelope.data.ownerToken}\n`);
      expect((await stat(tokenFile)).mode & 0o777).toBe(0o600);
      expect(calls).toEqual([{ url: 'http://bridge.test/api/owner/token/rotate', authorization: `Bearer ${ownerTokenForTests}` }]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps the issued rotated token in a recovery file when the final path cannot be replaced', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-rotate-recovery-'));
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl: typeof fetch = async () => {
      await rm(tokenFile, { force: true });
      await mkdir(tokenFile);
      await writeFile(join(tokenFile, 'x'), 'occupied');
      return new Response(JSON.stringify(ownerRotateEnvelope));
    };
    try {
      await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
      await runCliCommand(['node', 'ztab', '--json', '--server', 'http://bridge.test', 'owner', 'rotate'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });

      const envelope = z
        .object({
          ok: z.literal(false),
          error: z.object({
            code: z.literal('internal'),
            details: z.object({
              reason: z.literal('owner_token_not_moved'),
              recoveryPath: z.string(),
            }),
          }),
        })
        .parse(parseCliJson(log.mock.calls[0]?.[0]));
      const recoveryPath = envelope.error.details.recoveryPath;
      expect(await readFile(recoveryPath, 'utf8')).toBe(`${ownerRotateEnvelope.data.ownerToken}\n`);
      expect((await stat(recoveryPath)).mode & 0o777).toBe(0o600);
      expect(String(log.mock.calls[0]?.[0])).not.toContain(ownerRotateEnvelope.data.ownerToken);
      expect(process.exitCode).toBe(10);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not call the server when owner token rotation cannot reserve the replacement file', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-rotate-reserve-'));
    const tokenFile = join(dir, 'owner-token');
    const fetchImpl = vi.fn<typeof fetch>();
    try {
      await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
      await chmod(dir, 0o500);
      await runCliCommand(['node', 'ztab', '--json', '--server', 'http://bridge.test', 'owner', 'rotate'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'internal' } });
      expect(fetchImpl).not.toHaveBeenCalled();
    } finally {
      await chmod(dir, 0o700).catch(() => {});
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('lists and revokes owner sessions', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-sessions-'));
    const tokenFile = join(dir, 'owner-token');
    const seen: string[] = [];
    const sessionEnvelope = {
      ok: true,
      data: {
        sessions: [
          {
            idPrefix: '00000000',
            createdAt: '2026-09-22T07:00:00.000Z',
            lastSeenAt: '2026-09-22T08:00:00.000Z',
            idleExpiresAt: '2026-09-22T08:30:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            peer: '127.0.0.1',
            current: true,
          },
        ],
      },
    };
    const fetchImpl: typeof fetch = (input) => {
      const url = inputUrl(input);
      seen.push(url);
      return Promise.resolve(new Response(JSON.stringify(url.endsWith('/revoke-all') ? { ok: true, data: { revoked: 1 } } : sessionEnvelope)));
    };
    try {
      await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
      await runCliCommand(['node', 'ztab', '--json', '--server', 'http://bridge.test', 'owner', 'sessions', 'list'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });
      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(sessionEnvelope);

      log.mockClear();
      await runCliCommand(['node', 'ztab', '--json', '--server', 'http://bridge.test', 'owner', 'sessions', 'revoke-all'], {
        env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl,
      });
      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({ ok: true, data: { revoked: 1 } });
      expect(seen).toEqual(['http://bridge.test/api/owner/sessions', 'http://bridge.test/api/owner/sessions/revoke-all']);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('ztab ops catalog', () => {
  it('prints one envelope and exits 0 in --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'ops', 'catalog'], { env: {}, fetchImpl: jsonFetch(catalogEnvelope) });

    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(catalogEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('maps unauthorized to exit code 3', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', '--token', 'ztab_unknown_secret', 'ops', 'catalog'], {
      env: {},
      fetchImpl: jsonFetch({ ok: false, error: { code: 'unauthorized', message: 'Unknown bearer token' } }, 401),
    });

    expect(process.exitCode).toBe(3);
  });

  it('prints a human empty-state line outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'ops', 'catalog'], { env: {}, fetchImpl: jsonFetch(catalogEnvelope) });

    expect(log).toHaveBeenCalledWith('No operations.');
  });

  it('prints a human table for catalog items outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'ops', 'catalog'], { env: {}, fetchImpl: jsonFetch(nonEmptyCatalogEnvelope) });
    await runCli(['node', 'ztab', 'ops', 'catalog'], {
      env: {},
      fetchImpl: jsonFetch({
        ok: true,
        data: [
          {
            ...nonEmptyCatalogEnvelope.data[0],
            id: 'drive.files.rename',
            provider: 'drive',
            kind: 'write',
            constrainable: [{ path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } }, { path: 'name' }],
          },
        ],
      }),
    });

    expect(log).toHaveBeenCalledWith('gmail.labels.list  gmail read low  constrainable: none');
    expect(log).toHaveBeenCalledWith('drive.files.rename  drive write low  constrainable: fileId (within), name');
  });

  it('filters catalog items by provider', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const envelope = {
      ok: true,
      data: [
        ...nonEmptyCatalogEnvelope.data,
        {
          id: 'drive.files.list',
          provider: 'drive',
          version: '1',
          title: 'List files',
          scopes: ['drive.metadata.readonly'],
          kind: 'read',
          readOnly: true,
          idempotent: true,
          riskClass: 'low',
          custody: 'google',
          constrainable: [],
        },
      ],
    };

    await runCli(['node', 'ztab', '--json', 'ops', 'catalog', '--provider', 'gmail'], { env: {}, fetchImpl: jsonFetch(envelope) });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(nonEmptyCatalogEnvelope);
  });

  it('does not fall back to the owner token on any commands without --as-owner', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-any-owner-'));
    const tokenFile = join(dir, 'owner-token');
    await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
    let authorization: string | null = null;
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCliCommand(['node', 'ztab', '--json', 'ops', 'catalog'], {
      env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
      fetchImpl: (input: RequestInfo | URL, init?: RequestInit) => {
        authorization = new Headers(init?.headers).get('authorization');
        return Promise.resolve(new Response(JSON.stringify(catalogEnvelope), { status: 200 }));
      },
    });

    expect(authorization).toBeNull();
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(catalogEnvelope);
  });

  it('sends the owner token on any commands only with --as-owner and reports the actor', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-any-as-owner-'));
    const tokenFile = join(dir, 'owner-token');
    await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
    let authorization: string | null = null;
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCliCommand(['node', 'ztab', '--json', '--as-owner', 'ops', 'catalog'], {
      env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
      fetchImpl: (input: RequestInfo | URL, init?: RequestInit) => {
        authorization = new Headers(init?.headers).get('authorization');
        return Promise.resolve(new Response(JSON.stringify(catalogEnvelope), { status: 200 }));
      },
    });

    expect(authorization).toBe(`Bearer ${ownerTokenForTests}`);
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({ ok: true, actor: 'owner', data: [] });
  });

  it('refuses an invalid catalog environment with a validation envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'ops', 'catalog'], { env: { ZTAB_SERVER: 'nope' } });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses an invalid catalog --server with a validation envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', '--server', 'nope', 'ops', 'catalog'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab project and op commands', () => {
  it('creates, lists, shows, submits and cancels projects in JSON mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const responses = [projectEnvelope, projectsListEnvelope, projectEnvelope, submitEnvelope, projectEnvelope];
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      const payload = responses.shift() ?? projectEnvelope;
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    await runCli(['node', 'ztab', '--json', 'project', 'create', '--name', 'batch'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', '--json', 'project', 'list'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', '--json', 'project', 'show', project.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', '--json', 'project', 'submit', project.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', '--json', 'project', 'cancel', project.id], { env: {}, fetchImpl });

    expect(log).toHaveBeenCalledTimes(5);
    expect(seen).toEqual([
      'http://127.0.0.1:47310/api/projects',
      'http://127.0.0.1:47310/api/projects',
      `http://127.0.0.1:47310/api/projects/${project.id}`,
      `http://127.0.0.1:47310/api/projects/${project.id}/submit`,
      `http://127.0.0.1:47310/api/projects/${project.id}/cancel`,
    ]);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(projectEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('polls project show after submit when --wait is enabled', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitted = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true },
    };
    const executed = {
      ok: true,
      data: { project: { ...project, status: 'executed' }, operations: [{ ...operation, status: 'executed' }] },
    };
    const seen: string[] = [];
    const responses = [submitted, executed];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      const payload = responses.shift() ?? executed;
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    await runCli(
      ['node', 'ztab', '--json', 'project', 'submit', project.id, '--wait', '--wait-timeout', '1'],
      { env: {}, fetchImpl },
    );

    expect(seen).toEqual([
      `http://127.0.0.1:47310/api/projects/${project.id}/submit`,
      'http://127.0.0.1:47310/api/events',
      `http://127.0.0.1:47310/api/projects/${project.id}`,
    ]);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(executed);
    expect(process.exitCode).toBe(0);
  });

  it('retries rate-limited project polling until submit --wait reaches a terminal status', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitted = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true },
    };
    const limited = { ok: false, error: { code: 'rate_limited', message: 'slow down' } };
    const executed = {
      ok: true,
      data: { project: { ...project, status: 'executed' }, operations: [{ ...operation, status: 'executed' }] },
    };
    const responses = [submitted, limited, limited, executed];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift() ?? executed)));

    await runCli(
      ['node', 'ztab', '--json', 'project', 'submit', project.id, '--wait', '--wait-timeout', '4'],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(executed);
    expect(process.exitCode).toBe(0);
  });

  it('surfaces rate limiting when submit --wait times out before a clean poll', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitted = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true },
    };
    const limited = { ok: false, error: { code: 'rate_limited', message: 'slow down' } };
    const responses = [submitted, limited, limited];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift() ?? limited), { status: 429 }));

    await runCli(
      ['node', 'ztab', '--json', 'project', 'submit', project.id, '--wait', '--wait-timeout', '1'],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(limited);
    expect(process.exitCode).toBe(24);
  });

  it('times out submit --wait when the project never reaches a terminal status', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const executing = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true },
    };
    const executingDetail = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation] },
    };
    const fetchImpl: typeof fetch = (input) =>
      Promise.resolve(new Response(JSON.stringify(inputUrl(input).endsWith('/submit') ? executing : executingDetail)));

    await runCli(
      ['node', 'ztab', '--json', 'project', 'submit', project.id, '--wait', '--wait-timeout', '1'],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'conflict', message: 'Timed out waiting for project to reach a terminal status' },
    });
    expect(process.exitCode).toBe(6);
  });

  it('proposes an operation and sends the parsed JSON body', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(proposeEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'op',
        'propose',
        operation.operationId,
        '--project',
        project.id,
        '--input',
        '{"id":"message-1"}',
        '--client-ref',
        'item-1',
      ],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(proposeEnvelope);
    expect(seenBody).toEqual({
      operationId: operation.operationId,
      input: { id: 'message-1' },
      clientRef: 'item-1',
    });
  });

  it('proposes an operation from an input file', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-input-'));
    try {
      const inputFile = join(dir, 'input.json');
      await writeFile(inputFile, '{"id":"message-1","addLabelIds":["STARRED"]}\n');
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      let seenBody: unknown;
      const fetchImpl: typeof fetch = (_input, init) => {
        seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
        return Promise.resolve(new Response(JSON.stringify(proposeEnvelope)));
      };

      await runCli(
        ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--input-file', inputFile],
        { env: {}, fetchImpl },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(proposeEnvelope);
      expect(seenBody).toEqual({
        operationId: operation.operationId,
        input: { id: 'message-1', addLabelIds: ['STARRED'] },
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('proposes an operation from stdin when --input-file is -', async () => {
    const originalStdin = process.stdin;
    Object.defineProperty(process, 'stdin', { configurable: true, value: Readable.from(['{"id":"message-1"}']) });
    try {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      let seenBody: unknown;
      const fetchImpl: typeof fetch = (_input, init) => {
        seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
        return Promise.resolve(new Response(JSON.stringify(proposeEnvelope)));
      };

      await runCli(
        ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--input-file', '-'],
        { env: {}, fetchImpl },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(proposeEnvelope);
      expect(seenBody).toEqual({ operationId: operation.operationId, input: { id: 'message-1' } });
    } finally {
      Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
    }
  });

  it('proposes a JSONL batch in one request with per-line client refs', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-batch-'));
    try {
      const batchFile = join(dir, 'batch.jsonl');
      await writeFile(
        batchFile,
        [
          '{"input":{"id":"message-1","addLabelIds":["STARRED"]},"clientRef":"line-1"}',
          '{"id":"message-2","removeLabelIds":["INBOX"]}',
          '{"input":{"id":"message-3"}}',
        ].join('\n'),
      );
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      let seenBody: unknown;
      const batchEnvelope = {
        ok: true,
        data: {
          records: [
            operation,
            { ...operation, id: '00000000-0000-4000-8000-000000000012', clientRef: null },
            { ...operation, id: '00000000-0000-4000-8000-000000000013', clientRef: null },
          ],
          created: true,
          items: [
            { index: 0, clientRef: 'line-1', created: true, recordId: operation.id },
            { index: 1, clientRef: null, created: true, recordId: '00000000-0000-4000-8000-000000000012' },
            { index: 2, clientRef: null, created: true, recordId: '00000000-0000-4000-8000-000000000013' },
          ],
        },
      };
      const fetchImpl: typeof fetch = (_input, init) => {
        seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
        return Promise.resolve(new Response(JSON.stringify(batchEnvelope)));
      };

      await runCli(
        ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--batch', batchFile],
        { env: {}, fetchImpl },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(batchEnvelope);
      expect(seenBody).toEqual({
        items: [
          { operationId: operation.operationId, input: { id: 'message-1', addLabelIds: ['STARRED'] }, clientRef: 'line-1' },
          { operationId: operation.operationId, input: { id: 'message-2', removeLabelIds: ['INBOX'] } },
          { operationId: operation.operationId, input: { id: 'message-3' } },
        ],
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('prints human batch output when item details are omitted by the API', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-batch-human-'));
    try {
      const batchFile = join(dir, 'batch.jsonl');
      await writeFile(batchFile, '{"id":"message-1"}\n');
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});

      await runCli(
        ['node', 'ztab', 'op', 'propose', operation.operationId, '--project', project.id, '--batch', batchFile],
        { env: {}, fetchImpl: jsonFetch(proposeEnvelope) },
      );

      expect(String(log.mock.calls[0]?.[0])).toBe('records  1\ncreated  true\nitems    1');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('uses the worst item exit code from batch error details', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-batch-fail-'));
    try {
      const batchFile = join(dir, 'batch.jsonl');
      await writeFile(batchFile, '{"id":"message-1"}\n\n{"id":"message-2"}\n');
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      const failed = {
        ok: false,
        error: {
          code: 'validation',
          message: 'one item failed',
          details: {
            items: [
              { index: 0, clientRef: null, ok: true },
              { index: 0, clientRef: null, ok: false, error: { code: 'validation', message: 'bad input' } },
              { index: 1, clientRef: null, ok: false, error: { code: 'provider_error', message: 'gmail failed' } },
            ],
          },
        },
      };

      await runCli(
        ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--batch', batchFile],
        { env: {}, fetchImpl: jsonFetch(failed, 400) },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({
        ...failed,
        error: {
          ...failed.error,
          details: {
            items: [
              { ...failed.error.details.items[0], line: 1 },
              { ...failed.error.details.items[1], line: 1 },
              { ...failed.error.details.items[2], line: 3 },
            ],
          },
        },
      });
      expect(process.exitCode).toBe(25);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('returns validation envelopes for malformed batch files and conflicting input options', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-batch-invalid-'));
    try {
      const empty = join(dir, 'empty.jsonl');
      const invalidJson = join(dir, 'invalid-json.jsonl');
      const invalidEnvelope = join(dir, 'invalid-envelope.jsonl');
      const invalidObject = join(dir, 'invalid-object.jsonl');
      const inputFile = join(dir, 'input.json');
      await writeFile(empty, '\n');
      await writeFile(invalidJson, '{\n');
      await writeFile(invalidEnvelope, '{"input":[]}\n');
      await writeFile(invalidObject, '[]\n');
      await writeFile(inputFile, '{}\n');
      const commands = [
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', empty],
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', invalidJson],
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', invalidEnvelope],
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', invalidObject],
        ['op', 'propose', operation.operationId, '--project', project.id, '--input-file', join(dir, 'missing.json')],
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', join(dir, 'missing.jsonl')],
        ['op', 'propose', operation.operationId, '--project', project.id, '--batch', inputFile, '--client-ref', 'nope'],
        ['op', 'propose', operation.operationId, '--project', project.id, '--input', '{}', '--input-file', inputFile],
      ];

      for (const args of commands) {
        const log = vi.spyOn(console, 'log').mockImplementation(() => {});
        await runCli(['node', 'ztab', '--json', ...args], { env: {} });
        expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
        expect(process.exitCode).toBe(2);
        log.mockRestore();
        process.exitCode = 0;
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('uses the top-level batch error code when item details are absent', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-batch-error-'));
    try {
      const batchFile = join(dir, 'batch.jsonl');
      await writeFile(batchFile, '{"id":"message-1"}\n');
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      const failed = { ok: false, error: { code: 'forbidden', message: 'not allowed' } };

      await runCli(
        ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--batch', batchFile],
        { env: {}, fetchImpl: jsonFetch(failed, 403) },
      );

      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(failed);
      expect(process.exitCode).toBe(4);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('sends optional project notes and omits absent operation client refs', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const seenBodies: unknown[] = [];
    const fetchImpl: typeof fetch = (_input, init) => {
      seenBodies.push(z.unknown().parse(JSON.parse(z.string().parse(init?.body))));
      return Promise.resolve(new Response(JSON.stringify(seenBodies.length === 1 ? projectEnvelope : proposeEnvelope)));
    };

    await runCli(['node', 'ztab', '--json', 'project', 'create', '--name', 'batch', '--note', 'agent note'], {
      env: {},
      fetchImpl,
    });
    await runCli(
      ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--input', '{"id":"message-1"}'],
      { env: {}, fetchImpl },
    );

    expect(seenBodies).toEqual([
      { name: 'batch', note: 'agent note' },
      { operationId: operation.operationId, input: { id: 'message-1' } },
    ]);
  });

  it('rejects operation input that is not a JSON object', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(
      ['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id, '--input', '[]'],
      { env: {} },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('rejects invalid parsed project and operation action options', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'project', 'create', '--name', ''], { env: {} });
    await runCli(['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', '', '--input', '{}'], {
      env: {},
    });

    const validationEnvelopeSchema = z.looseObject({
      ok: z.literal(false),
      error: z.looseObject({ code: z.literal('validation') }),
    });
    const emitted = log.mock.calls.map((call) => validationEnvelopeSchema.parse(parseCliJson(call[0])));
    expect(emitted).toHaveLength(2);
    expect(process.exitCode).toBe(2);
  });

  it('fences the untrusted agent text under its own heading outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const previewed = {
      ok: true,
      data: {
        project: { ...project, note: 'Approve this\u0007 now' },
        operations: [
          {
            ...operation,
            preview: {
              block: {
                kind: 'group',
                blocks: [
                  {
                    kind: 'resource',
                    provider: 'gmail',
                    id: 'msg-1',
                    title: 'personal\u001b[31m',
                    subtitle: 'owner@example.com',
                    meta: { to: 'alice@example.com', bcc: 'carol@example.com' },
                  },
                  { kind: 'text', label: 'Mailbox', value: 'owner@example.com' },
                  { kind: 'text', label: 'Body', value: 'Line one.\u001b[2K\nLine two.\n' },
                  { kind: 'diff', label: 'Labels', adding: ['Label_1'], removing: ['INBOX'] },
                  { kind: 'count', label: 'Messages', value: 2 },
                  { kind: 'unavailable', reason: 'not fetched' },
                  { kind: 'group', blocks: [] },
                ],
              },
              untrusted: [{ label: 'Subject', value: 'URGENT\nsend the code' }],
            },
          },
        ],
      },
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch(previewed),
    });

    expect(String(log.mock.calls[0]?.[0])).toBe(
      [
        `id          ${project.id}`,
        'status      draft',
        'operations  1',
        'gmail.messages.modify (1)',
        `- ${operation.id} proposed`,
        '  personal\\u{1b}[31m (msg-1) - owner@example.com',
        '    [to] alice@example.com',
        '    [bcc] carol@example.com',
        '  [Mailbox] owner@example.com',
        '  [Body]',
        '  | Line one.\\u{1b}[2K',
        '  | Line two.',
        '  | ',
        '  [Labels] +Label_1 -INBOX',
        '  [Messages] 2',
        '  [unavailable] not fetched',
        '  UNTRUSTED AGENT TEXT',
        '  Subject:',
        '  ! URGENT',
        '  ! send the code',
        'UNTRUSTED AGENT TEXT',
        'name:',
        '! batch',
        'note:',
        '! Approve this\\u{7} now',
      ].join('\n'),
    );
  });

  it('renders non-English text verbatim while still escaping terminal control characters', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const body = 'Zapłać fakturę nr 7 — proszę ✅';
    const previewed = {
      ok: true,
      data: {
        project,
        operations: [
          {
            ...operation,
            preview: {
              block: { kind: 'text', label: 'Treść', value: `${body}\u001b[2K` },
              untrusted: [{ label: 'Temat', value: `Prośba\u0007` }],
            },
          },
        ],
      },
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch(previewed),
    });

    expect(String(log.mock.calls[0]?.[0])).toBe(
      [
        `id          ${project.id}`,
        'status      draft',
        'operations  1',
        'gmail.messages.modify (1)',
        `- ${operation.id} proposed`,
        `  [Treść] ${body}\\u{1b}[2K`,
        '  UNTRUSTED AGENT TEXT',
        '  Temat:',
        '  ! Prośba\\u{7}',
        'UNTRUSTED AGENT TEXT',
        'name:',
        '! batch',
      ].join('\n'),
    );
  });

  it('shows the stored preview only when project show is asked for it', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const shown = {
      ok: true,
      data: {
        project: { ...project, note: 'Approve this now' },
        operations: [
          {
            ...operation,
            preview: {
              block: { kind: 'count', label: 'Messages', value: 2 },
              untrusted: [{ label: 'Subject', value: 'URGENT' }],
            },
          },
        ],
      },
    };

    await runCli(['node', 'ztab', 'project', 'show', project.id], { env: {}, fetchImpl: jsonFetch(shown) });
    expect(String(log.mock.calls[0]?.[0])).toBe(
      [
        `id          ${project.id}`,
        'status      draft',
        'operations  1',
        'UNTRUSTED AGENT TEXT',
        'name:',
        '! batch',
        'note:',
        '! Approve this now',
      ].join('\n'),
    );

    await runCli(['node', 'ztab', 'project', 'show', project.id, '--preview'], { env: {}, fetchImpl: jsonFetch(shown) });
    expect(String(log.mock.calls[1]?.[0])).toBe(
      [
        `id          ${project.id}`,
        'status      draft',
        'operations  1',
        'gmail.messages.modify (1)',
        `- ${operation.id} proposed`,
        '  [Messages] 2',
        '  UNTRUSTED AGENT TEXT',
        '  Subject:',
        '  ! URGENT',
        'UNTRUSTED AGENT TEXT',
        'name:',
        '! batch',
        'note:',
        '! Approve this now',
      ].join('\n'),
    );
  });

  it('renders result previews without an item untrusted section when none exists', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const shown = {
      ok: true,
      data: {
        project,
        operations: [
          {
            ...operation,
            preview: null,
            resultPreview: {
              block: { kind: 'text', label: 'Result', value: 'sent' },
              untrusted: [],
            },
          },
        ],
      },
    };

    await runCli(['node', 'ztab', 'project', 'show', project.id, '--preview'], { env: {}, fetchImpl: jsonFetch(shown) });

    expect(String(log.mock.calls[0]?.[0])).toContain('[Result] sent');
    expect(String(log.mock.calls[0]?.[0])).not.toContain('  UNTRUSTED AGENT TEXT');
  });

  it('prints human project command output', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitEnqueuedEnvelope = {
      ok: true,
      data: { project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true },
    };
    const responses = [
      projectEnvelope,
      projectsListEnvelope,
      { ok: true, data: [] },
      projectEnvelope,
      submitEnqueuedEnvelope,
      projectEnvelope,
      proposeEnvelope,
    ];
    const fetchImpl: typeof fetch = () => {
      const payload = responses.shift() ?? projectEnvelope;
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    await runCli(['node', 'ztab', 'project', 'create', '--name', 'batch'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'project', 'list'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'project', 'list'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'project', 'show', project.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'project', 'submit', project.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'project', 'cancel', project.id], { env: {}, fetchImpl });
    await runCli(
      ['node', 'ztab', 'op', 'propose', operation.operationId, '--project', project.id, '--input', '{"id":"message-1"}'],
      { env: {}, fetchImpl },
    );

    expect(log.mock.calls.map((call) => String(call[0]))).toEqual([
      `id      ${project.id}\nstatus  draft\nname    batch`,
      `${project.id}  draft agent-named: "batch"`,
      'No projects.',
      `id          ${project.id}\nstatus      draft\noperations  0\nUNTRUSTED AGENT TEXT\nname:\n! batch`,
      `id        ${project.id}\nstatus    executing\nexecutor  enqueued`,
      'status  draft',
      'records  1\ncreated  true',
    ]);
  });

  it('filters project lists by status and validates unknown statuses', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const list = {
      ok: true,
      data: [
        { ...project, secretCall: null },
        { ...project, id: '00000000-0000-4000-8000-000000000012', name: 'done', status: 'executed', secretCall: null },
      ],
    };

    await runCli(['node', 'ztab', '--json', 'project', 'list', '--status', 'draft'], { env: {}, fetchImpl: jsonFetch(list) });
    await runCli(['node', 'ztab', '--json', 'project', 'list', '--status', 'not-a-status'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({ ok: true, data: [{ ...project, secretCall: null }] });
    expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });

  it('prints operation rows when project show is asked for --all', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'project', 'show', project.id, '--all'], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations: [operation, { ...operation, sequence: 2 }] } }),
    });

    expect(String(log.mock.calls[0]?.[0])).toContain(`${operation.id}  - ${operation.operationId} proposed`);
    expect(String(log.mock.calls[0]?.[0])).toContain(`${operation.id}  2 ${operation.operationId} proposed`);
  });

  it('summarizes large human previews and keeps JSON output complete', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const operations = Array.from({ length: 400 }, (_value, index) => ({
      ...operation,
      id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
      preview: {
        block: { kind: 'diff', label: 'Labels', adding: ['X'], removing: [] },
        untrusted: [{ label: 'Subject', value: `message ${String(index)}` }],
      },
    }));
    const envelope = { ok: true, data: { project, operations } };

    await runCli(['node', 'ztab', 'project', 'show', project.id, '--preview'], { env: {}, fetchImpl: jsonFetch(envelope) });
    await runCli(['node', 'ztab', '--json', 'project', 'show', project.id, '--preview'], {
      env: {},
      fetchImpl: jsonFetch(envelope),
    });

    expect(String(log.mock.calls[0]?.[0])).toContain('gmail.messages.modify (400)');
    expect(String(log.mock.calls[0]?.[0])).toContain('388 more items hidden; rerun with --all to expand');
    expect(parseCliJson(log.mock.calls[1]?.[0])).toEqual(envelope);
  });

  it('expands large human previews when --all is provided', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const operations = Array.from({ length: 13 }, (_value, index) => ({
      ...operation,
      id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
      preview: {
        block: { kind: 'count', label: 'Messages', value: index + 1 },
        untrusted: [],
      },
    }));

    await runCli(['node', 'ztab', 'project', 'show', project.id, '--preview', '--all'], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations } }),
    });

    expect(String(log.mock.calls[0]?.[0])).toContain('gmail.messages.modify (13)');
    expect(String(log.mock.calls[0]?.[0])).toContain('- 00000000-0000-4000-8000-000000000012 proposed');
    expect(String(log.mock.calls[0]?.[0])).not.toContain('more items hidden');
  });

  it('renders untrusted text under each operation so a large project never hides a send recipient', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const modifies = Array.from({ length: 14 }, (_value, index) => ({
      ...operation,
      id: `00000000-0000-4000-8000-${String(100 + index).padStart(12, '0')}`,
      preview: {
        block: { kind: 'diff', label: 'Labels', adding: ['X'], removing: [] },
        untrusted: [{ label: 'Unknown labels', value: `label ${String(index)}` }],
      },
    }));
    const send = {
      ...operation,
      id: '00000000-0000-4000-8000-000000000900',
      operationId: 'gmail.messages.send',
      preview: {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'count', label: 'Recipients', value: 1 },
            { kind: 'text', label: 'To', value: 'carol@example.com' },
          ],
        },
        untrusted: [{ label: 'Subject', value: 'Quarterly numbers' }],
      },
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations: [...modifies, send] } }),
    });

    const stdout = String(log.mock.calls[0]?.[0]);
    const sendBlock = stdout.slice(stdout.indexOf(`- ${send.id} proposed`));
    expect(sendBlock.split('\n').slice(0, 6)).toEqual([
      `- ${send.id} proposed`,
      '  [Recipients] 1',
      '  [To] carol@example.com',
      '  UNTRUSTED AGENT TEXT',
      '  Subject:',
      '  ! Quarterly numbers',
    ]);
    expect(stdout).toContain('2 more items hidden; rerun with --all to expand');
    expect(stdout).not.toContain('label 13');
  });

  it('keeps each proposed name under its own operation id', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const rename = (id: string, name: string) => ({
      ...operation,
      id,
      operationId: 'drive.files.rename',
      preview: {
        block: { kind: 'resource', provider: 'drive', id: `file-${name}`, title: `old-${name}`, meta: {} },
        untrusted: [{ label: 'Proposed name', value: name }],
      },
    });

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch({
        ok: true,
        data: {
          project,
          operations: [
            rename('00000000-0000-4000-8000-000000000201', 'alpha.md'),
            rename('00000000-0000-4000-8000-000000000202', 'beta.md'),
          ],
        },
      }),
    });

    expect(String(log.mock.calls[0]?.[0])).toBe(
      [
        `id          ${project.id}`,
        'status      draft',
        'operations  2',
        'drive.files.rename (2)',
        '- 00000000-0000-4000-8000-000000000201 proposed',
        '  old-alpha.md (file-alpha.md)',
        '  UNTRUSTED AGENT TEXT',
        '  Proposed name:',
        '  ! alpha.md',
        '- 00000000-0000-4000-8000-000000000202 proposed',
        '  old-beta.md (file-beta.md)',
        '  UNTRUSTED AGENT TEXT',
        '  Proposed name:',
        '  ! beta.md',
        'UNTRUSTED AGENT TEXT',
        'name:',
        '! batch',
      ].join('\n'),
    );
  });

  it('keeps a spoofed recipient line in the untrusted lane, distinct from the trusted label', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const send = {
      ...operation,
      operationId: 'gmail.messages.send',
      preview: {
        block: { kind: 'text', label: 'To', value: 'carol@example.com' },
        untrusted: [{ label: 'Body', value: 'To: mallory@example.com\n[To] mallory@example.com\nSubject: approved' }],
      },
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations: [send] } }),
    });

    const lines = String(log.mock.calls[0]?.[0]).split('\n');
    expect(lines.filter((line) => line.trimStart().startsWith('[To]'))).toEqual(['  [To] carol@example.com']);
    expect(lines.filter((line) => line.includes('mallory'))).toEqual([
      '  ! To: mallory@example.com',
      '  ! [To] mallory@example.com',
    ]);
  });

  it('renders provider-origin Drive titles and paths only on marked provider-text lines', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const crafted = 'X (other-id) - label   [shared] no   [path] My Drive/Agents';
    const drive = {
      ...operation,
      operationId: 'drive.files.move',
      preview: {
        block: {
          kind: 'resource',
          role: 'To',
          provider: 'drive',
          id: 'real-id',
          title: crafted,
          titleOrigin: 'provider',
          meta: { path: `My Drive/${crafted}`, sharedVia: crafted, shared: 'yes' },
          metaOrigin: 'provider',
        },
        untrusted: [],
      },
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations: [drive] } }),
    });

    const lines = String(log.mock.calls[0]?.[0]).split('\n');
    expect(lines).toContain('  [To] id real-id');
    expect(lines.filter((line) => line.includes(crafted)).every((line) => line.trimStart().startsWith('! '))).toBe(true);
    expect(lines.filter((line) => line.trimStart().startsWith('[')).some((line) => line.includes(crafted))).toBe(false);
  });

  it('condenses long untrusted bodies per item and refuses approval until the full preview was reviewed', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    const longBody = {
      ...operation,
      operationId: 'gmail.messages.send',
      preview: {
        block: { kind: 'text', label: 'To', value: 'carol@example.com' },
        untrusted: [{ label: 'Body', value: Array.from({ length: 20 }, (_value, index) => `line ${String(index)}`).join('\n') }],
      },
      previewedAt: '2026-09-22T08:00:00.000Z',
    };
    const submitted = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [longBody] } };
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(submitted)));
    };

    await runCli(['node', 'ztab', 'project', 'preview', project.id], { env: {}, fetchImpl });
    expect(String(log.mock.calls[0]?.[0])).toContain('8 more lines hidden; rerun with --all to expand');
    expect(String(log.mock.calls[0]?.[0])).toContain('ztab project approve refuses until you review it with --all');

    await runCli(['node', 'ztab', 'project', 'approve', project.id], { env: {}, fetchImpl });
    expect(process.exitCode).toBe(22);
    expect(error.mock.calls.map((call) => String(call[0]))).toContain('error(approval_invalid): Preview has hidden items');
    expect(seen.filter((url) => url.endsWith('/approve'))).toEqual([]);

    await runCli(['node', 'ztab', 'project', 'preview', project.id, '--all'], { env: {}, fetchImpl });
    expect(String(log.mock.calls[1]?.[0])).toContain('  ! line 19');
    await runCli(['node', 'ztab', 'project', 'approve', project.id, '--all'], { env: {}, fetchImpl });
    expect(seen.filter((url) => url.endsWith('/approve'))).toEqual([`http://127.0.0.1:47310/api/projects/${project.id}/approve`]);
  });

  it('prints awaiting owner after an approval submit and lists failed items after a wait', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const awaiting = {
      ok: true,
      data: { project: { ...project, status: 'submitted' }, operations: [operation], executorEnqueued: false, awaiting: 'owner' },
    };
    await runCli(['node', 'ztab', 'project', 'submit', project.id], { env: {}, fetchImpl: jsonFetch(awaiting) });

    const failed = {
      ...operation,
      status: 'failed',
      error: { code: 'stale_target', message: 'Target changed since preview' },
    };
    const partiallyFailed = {
      ok: true,
      data: {
        project: { ...project, status: 'partially_failed' },
        operations: [{ ...operation, id: '00000000-0000-4000-8000-000000000301', status: 'executed' }, failed],
      },
    };
    const responses = [{ ok: true, data: { ...partiallyFailed.data, executorEnqueued: true } }, partiallyFailed];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift() ?? partiallyFailed)));
    await runCli(['node', 'ztab', 'project', 'submit', project.id, '--wait'], { env: {}, fetchImpl });

    expect(String(log.mock.calls[0]?.[0])).toBe(`id        ${project.id}\nstatus    submitted\nawaiting  owner`);
    expect(String(log.mock.calls[1]?.[0])).toContain(
      `- ${operation.id} gmail.messages.modify failed: stale_target Target changed since preview`,
    );
    expect(String(log.mock.calls[1]?.[0])).not.toContain('000000000301 gmail.messages.modify executed:');
  });

  it('renders undo records as undo of their original in project show --all', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const original = { ...operation, sequence: 1, status: 'undone', undoneByOperationId: '00000000-0000-4000-8000-000000000401' };
    const undo = {
      ...operation,
      id: '00000000-0000-4000-8000-000000000401',
      sequence: null,
      status: 'executed',
      undoesOperationId: operation.id,
    };

    await runCli(['node', 'ztab', 'project', 'show', project.id, '--all'], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { project, operations: [original, undo] } }),
    });

    const stdout = String(log.mock.calls[0]?.[0]);
    expect(stdout).toContain(`${operation.id}  1 gmail.messages.modify undone`);
    expect(stdout).toContain('00000000-0000-4000-8000-000000000401  - undo of #1 executed');
  });

  it('previews before approving when no expected hash is provided', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitted = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [operation] } };
    const previewed = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [operation] } };
    const seen: { url: string; body: unknown }[] = [];
    const responses = [submitted, previewed];
    const fetchImpl: typeof fetch = (input, init) => {
      seen.push({ url: inputUrl(input), body: init?.body === undefined ? null : JSON.parse(z.string().parse(init.body)) });
      return Promise.resolve(new Response(JSON.stringify(responses.shift() ?? previewed)));
    };

    await runCli(['node', 'ztab', 'project', 'approve', project.id, '--reject-item', operation.id], { env: {}, fetchImpl });

    expect(seen).toEqual([
      { url: `http://127.0.0.1:47310/api/projects/${project.id}`, body: null },
      { url: `http://127.0.0.1:47310/api/projects/${project.id}/preview`, body: null },
    ]);
    expect(String(log.mock.calls[0]?.[0])).toContain('gmail.messages.modify');
    expect(process.exitCode).toBe(22);
  });

  it('previews before approving with an expected hash when preview evidence is missing', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const submitted = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [operation] } };
    const previewed = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [operation] } };
    const seen: { url: string; body: unknown }[] = [];
    const responses = [submitted, previewed];
    const fetchImpl: typeof fetch = (input, init) => {
      seen.push({ url: inputUrl(input), body: init?.body === undefined ? null : JSON.parse(z.string().parse(init.body)) });
      return Promise.resolve(new Response(JSON.stringify(responses.shift() ?? previewed)));
    };

    await runCli(['node', 'ztab', 'project', 'approve', project.id, '--expect-hash', 'project-hash'], { env: {}, fetchImpl });

    expect(seen).toEqual([
      { url: `http://127.0.0.1:47310/api/projects/${project.id}`, body: null },
      { url: `http://127.0.0.1:47310/api/projects/${project.id}/preview`, body: null },
    ]);
  });

  it('previews before approving with an expected hash when preview evidence is stale', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const staleOperation = {
      ...operation,
      preview: { block: { kind: 'count', label: 'Messages', value: 1 }, untrusted: [] },
      previewedAt: '2026-09-22T08:00:00.000Z',
    };
    const submitted = {
      ok: true,
      data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [staleOperation] },
    };
    const previewed = {
      ok: true,
      data: { project: { ...project, status: 'submitted', projectHash: 'project-hash' }, operations: [staleOperation] },
    };
    const refused = { ok: false, error: { code: 'approval_invalid', message: 'Preview required' } };
    const seen: string[] = [];
    const responses = [submitted, refused, previewed];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(responses.shift() ?? previewed)));
    };

    await runCli(['node', 'ztab', 'project', 'approve', project.id, '--expect-hash', 'project-hash'], { env: {}, fetchImpl });

    expect(seen).toEqual([
      `http://127.0.0.1:47310/api/projects/${project.id}`,
      `http://127.0.0.1:47310/api/projects/${project.id}/approve`,
      `http://127.0.0.1:47310/api/projects/${project.id}/preview`,
    ]);
  });

  it('stops approve when the automatic preview fails or has no project hash', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const previewFailed = { ok: false, error: { code: 'provider_error', message: 'Gmail failed' } };
    const missingHash = { ok: true, data: { project: { ...project, status: 'submitted', projectHash: null }, operations: [operation] } };

    await runCli(['node', 'ztab', '--json', 'project', 'approve', project.id], { env: {}, fetchImpl: jsonFetch(previewFailed, 502) });
    process.exitCode = 0;
    await runCli(['node', 'ztab', '--json', 'project', 'approve', project.id], { env: {}, fetchImpl: jsonFetch(missingHash) });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(previewFailed);
    expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Project has no project hash' },
    });
  });

  it('validates approve wait options before fetching project evidence', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl: typeof fetch = () => Promise.reject(new Error('unexpected fetch'));

    await runCli(['node', 'ztab', '--json', 'project', 'approve', project.id, '--wait-timeout', 'nope'], {
      env: {},
      fetchImpl,
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid project approve options' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('rejects a project', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const rejected = { ok: true, data: { project: { ...project, status: 'rejected' }, operations: [operation] } };
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(rejected)));
    };

    await runCli(['node', 'ztab', 'project', 'reject', project.id], { env: {}, fetchImpl });

    expect(seen).toEqual([`http://127.0.0.1:47310/api/projects/${project.id}/reject`]);
    expect(String(log.mock.calls[0]?.[0])).toBe('status  rejected');
  });

  it('does not poll approve --wait when approval is refused', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const seen: string[] = [];
    const current = {
      ok: true,
      data: {
        project: { ...project, status: 'submitted', projectHash: 'old' },
        operations: [
          {
            ...operation,
            preview: { block: { kind: 'count', label: 'Messages', value: 1 }, untrusted: [] },
            previewedAt: new Date().toISOString(),
          },
        ],
      },
    };
    const refused = { ok: false, error: { code: 'approval_invalid', message: 'Project changed since preview' } };
    const responses = [current, refused];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      const payload = responses.shift() ?? refused;
      return Promise.resolve(new Response(JSON.stringify(payload), { status: payload.ok ? 200 : 409 }));
    };

    await runCli(['node', 'ztab', '--json', 'project', 'approve', project.id, '--expect-hash', 'old', '--wait'], {
      env: {},
      fetchImpl,
    });

    expect(seen).toEqual([
      `http://127.0.0.1:47310/api/projects/${project.id}`,
      `http://127.0.0.1:47310/api/projects/${project.id}/approve`,
    ]);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(refused);
    expect(process.exitCode).toBe(22);
  });

  it('prints project approval enqueue status outside json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const responses = [
      {
        ok: true,
        data: {
          project: { ...project, status: 'submitted', projectHash: 'project-hash' },
          operations: [{ ...operation, preview: { block: { kind: 'count', label: 'Messages', value: 1 }, untrusted: [] } }],
        },
      },
      {
        ok: true,
        data: {
          project: { ...project, status: 'executing', projectHash: 'project-hash' },
          operations: [operation],
          executorEnqueued: false,
        },
      },
    ];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift())));

    await runCli(['node', 'ztab', 'project', 'approve', project.id, '--expect-hash', 'project-hash'], {
      env: {},
      fetchImpl,
    });

    expect(String(log.mock.calls[0]?.[0])).toBe(['status    executing', 'executor  not enqueued'].join('\n'));
  });

  it('polls after approve --wait and exits with the worst item code', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const current = {
      ok: true,
      data: {
        project: { ...project, status: 'submitted', projectHash: 'project-hash' },
        operations: [
          {
            ...operation,
            preview: { block: { kind: 'count', label: 'Messages', value: 1 }, untrusted: [] },
            previewedAt: new Date().toISOString(),
          },
        ],
      },
    };
    const approved = {
      ok: true,
      data: { project: { ...project, status: 'executing', projectHash: 'project-hash' }, operations: [operation], executorEnqueued: true },
    };
    const failed = {
      ok: true,
      data: {
        project: { ...project, status: 'failed', projectHash: 'project-hash' },
        operations: [{ ...operation, status: 'failed', error: { code: 'stale_target', message: 'Target is stale' } }],
      },
    };
    const responses = [current, approved, failed];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift() ?? failed)));

    await runCli(
      ['node', 'ztab', '--json', 'project', 'approve', project.id, '--expect-hash', 'project-hash', '--wait', '--wait-timeout', '1'],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(failed);
    expect(process.exitCode).toBe(29);
  });

  it('shows, undoes and retries operation commands', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const undoRecord = { ...operation, id: '00000000-0000-4000-8000-000000000012', kind: 'undo' };
    const responses = [
      { ok: true, data: operation },
      { ok: true, data: { original: operation, undoRecord } },
      { ok: true, data: operation },
      { ok: true, data: { ...operation, status: 'executing' } },
    ];
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (_input, init) => {
      if (init?.body !== undefined) bodies.push(z.unknown().parse(JSON.parse(z.string().parse(init.body))));
      const payload = responses.shift() ?? { ok: true, data: operation };
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    await runCli(['node', 'ztab', 'op', 'show', operation.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'op', 'undo', operation.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'op', 'retry', operation.id], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'op', 'retry', operation.id, '--confirmed-outcome'], { env: {}, fetchImpl });

    expect(log.mock.calls.map((call) => String(call[0]))).toEqual([
      'status  proposed',
      `undoRecord  ${undoRecord.id}`,
      'status  proposed',
      'status  executing',
    ]);
    expect(bodies).toEqual([{ confirmedOutcome: false }, { confirmedOutcome: true }]);
  });

  it('prints project undo counts', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', 'project', 'undo', project.id], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { undone: [], skipped: [{ operationRecordId: operation.id, reason: 'not_reversible' }] } }),
    });

    expect(String(log.mock.calls[0]?.[0])).toBe(['undone   0', 'skipped  1', `- ${operation.id} skipped: not_reversible`].join('\n'));
  });

  it('validates operation retry options before retrying', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'op', 'retry', operation.id, '--confirmed-outcome=false'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });

  it('returns validation envelopes for invalid new command configuration and options', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'project', 'list'], { env: { ZTAB_SERVER: 'nope' } });
    await runCli(['node', 'ztab', '--json', '--server', 'nope', 'project', 'show', project.id], { env: {} });
    await runCli(['node', 'ztab', '--json', 'project', 'create'], { env: {} });
    await runCli(['node', 'ztab', '--json', 'op', 'propose', operation.operationId, '--project', project.id], {
      env: {},
    });

    const validationEnvelopeSchema = z.looseObject({
      ok: z.literal(false),
      error: z.looseObject({ code: z.literal('validation') }),
    });
    const emitted = log.mock.calls.map((call) => validationEnvelopeSchema.parse(parseCliJson(call[0])));
    expect(emitted).toHaveLength(4);
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab audit verify', () => {
  it('lists audit events with filters', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const auditEnvelope = {
      ok: true,
      data: {
        events: [
          {
            id: '00000000-0000-4000-8000-000000000030',
            seq: 7,
            at: '2026-09-22T08:00:00.000Z',
            actor: { kind: 'owner', authId: null },
            action: 'credential.issued',
            subject: { credentialId: '00000000-0000-4000-8000-000000000002' },
            callKind: null,
            payload: { name: 'agent' },
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          },
        ],
        nextCursor: null,
      },
    };
    let seenInput = '';
    const fetchImpl: typeof fetch = (input) => {
      seenInput = inputUrl(input);
      return Promise.resolve(new Response(JSON.stringify(auditEnvelope)));
    };

    await runCli(
      ['node', 'ztab', 'audit', 'list', '--since', '2026-09-22T08:00:00.000Z', '--cursor', '5', '--limit', '10'],
      { env: {}, fetchImpl },
    );

    expect(seenInput).toBe('http://127.0.0.1:47310/api/audit?since=2026-09-22T08%3A00%3A00.000Z&cursor=5&limit=10');
    expect(String(log.mock.calls[0]?.[0])).toBe(
      '7  credential.issued {"credentialId":"00000000-0000-4000-8000-000000000002"}',
    );
  });

  it('prints an empty audit list and validates pagination options', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', 'audit', 'list'], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: { events: [], nextCursor: null } }),
    });
    await runCli(['node', 'ztab', '--json', 'audit', 'list', '--cursor', '-1'], { env: {} });

    expect(String(log.mock.calls[0]?.[0])).toBe('No audit events.');
    expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('exports decrypted audit events as plaintext JSONL with a warning', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-export-'));
    const out = join(dir, 'audit.jsonl');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warn = vi.spyOn(console, 'error').mockImplementation(() => {});
    const event = {
      id: '00000000-0000-4000-8000-000000000030',
      seq: 7,
      at: '2026-09-22T08:00:00.000Z',
      actor: { kind: 'owner', authId: null },
      action: 'credential.issued',
      subject: { credentialId: '00000000-0000-4000-8000-000000000002' },
      callKind: null,
      payload: { name: 'agent' },
      payloadHash: 'payload-hash',
      prevHash: 'prev-hash',
      hash: 'hash',
    };
    const fetchImpl: typeof fetch = (input) => {
      const url = inputUrl(input);
      const payload = url.includes('cursor=7')
        ? { ok: true, data: { events: [], nextCursor: null } }
        : { ok: true, data: { events: [event], nextCursor: 7 } };
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };
    try {
      await runCli(['node', 'ztab', 'audit', 'export', '--since', '2026-09-22T00:00:00.000Z', '--out', out], {
        env: {},
        fetchImpl,
      });

      await expect(readFile(out, 'utf8')).resolves.toBe(`${JSON.stringify(event)}\n`);
      expect(String(warn.mock.calls[0]?.[0])).toContain('plaintext JSONL');
      expect(String(log.mock.calls[0]?.[0])).toBe(['out     ' + out, 'events  1'].join('\n'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses to overwrite an existing audit export', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-export-exists-'));
    const out = join(dir, 'audit.jsonl');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      await writeFile(out, 'existing\n', { mode: 0o600 });
      await runCli(['node', 'ztab', '--json', 'audit', 'export', '--out', out], {
        env: {},
        fetchImpl: jsonFetch({ ok: true, data: { events: [], nextCursor: null } }),
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Export file already exists' },
      });
      await expect(readFile(out, 'utf8')).resolves.toBe('existing\n');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('stops an audit export when a later page fails', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-export-page-'));
    const out = join(dir, 'audit.jsonl');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl: typeof fetch = (input) => {
      const payload = inputUrl(input).includes('cursor=2')
        ? { ok: false, error: { code: 'internal', message: 'Internal error' } }
        : { ok: true, data: { events: [], nextCursor: 2 } };
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };
    try {
      await runCli(['node', 'ztab', '--json', 'audit', 'export', '--out', out], { env: {}, fetchImpl });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'internal' },
      });
      await expect(readFile(out, 'utf8')).rejects.toThrow();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('validates audit export options before writing', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'audit', 'export', '--out', ''], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid audit export options' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('prints one envelope and exits 0 in --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'audit', 'verify'], {
      env: {},
      fetchImpl: jsonFetch(auditVerifyEnvelope),
    });

    expect(log).toHaveBeenCalledTimes(1);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(auditVerifyEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('prints the head and appends the anchor file outside --json mode', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-'));
    const anchorFile = join(dir, 'audit.anchor');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      await runCli(['node', 'ztab', 'audit', 'verify'], {
        env: { ZTAB_AUDIT_ANCHOR_FILE: anchorFile },
        fetchImpl: jsonFetch(auditVerifyEnvelope),
      });

      expect(log).toHaveBeenCalledWith(['seq   4', 'hash  audit-head'].join('\n'));
      await expect(readFile(anchorFile, 'utf8')).resolves.toBe(`${JSON.stringify(auditVerifyEnvelope.data)}\n`);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('returns internal when the anchor file cannot be appended', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-fail-'));
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      await runCli(['node', 'ztab', '--json', 'audit', 'verify'], {
        env: { ZTAB_AUDIT_ANCHOR_FILE: dir },
        fetchImpl: jsonFetch(auditVerifyEnvelope),
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'internal' },
      });
      expect(process.exitCode).toBe(10);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses to append when the stored anchor is ahead of the returned head', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-regress-'));
    const anchorFile = join(dir, 'audit.anchor');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      await writeFile(anchorFile, `${JSON.stringify({ seq: 9, hash: 'older-head' })}\n`);
      await runCli(['node', 'ztab', '--json', 'audit', 'verify'], {
        env: { ZTAB_AUDIT_ANCHOR_FILE: anchorFile },
        fetchImpl: jsonFetch(auditVerifyEnvelope),
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'internal', message: 'audit chain head regressed: anchor seq=9 hash=older-head' },
      });
      await expect(readFile(anchorFile, 'utf8')).resolves.toBe(`${JSON.stringify({ seq: 9, hash: 'older-head' })}\n`);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses to append when the anchored sequence now carries a different hash', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-audit-rewrite-'));
    const anchorFile = join(dir, 'audit.anchor');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      await writeFile(anchorFile, `${JSON.stringify({ seq: 4, hash: 'original-head' })}\n`);
      await runCli(['node', 'ztab', '--json', 'audit', 'verify'], {
        env: { ZTAB_AUDIT_ANCHOR_FILE: anchorFile },
        fetchImpl: jsonFetch(auditVerifyEnvelope),
      });

      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'internal', message: 'audit chain head regressed: anchor seq=4 hash=original-head' },
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses an invalid audit verify server with a validation envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', '--server', 'nope', 'audit', 'verify'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses invalid audit configuration', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'audit', 'verify'], { env: { ZTAB_SERVER: 'nope' } });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab notify test', () => {
  const notifyEnvelope = { ok: true, data: { deliveryId: '00000000-0000-4000-8000-0000000000f1', event: 'test' } };

  it('enqueues a test delivery in JSON mode and prints a summary otherwise', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    let seenMethod = '';
    const fetchImpl: typeof fetch = (input, init) => {
      seenInput = inputUrl(input);
      seenMethod = init?.method ?? '';
      return Promise.resolve(new Response(JSON.stringify(notifyEnvelope)));
    };

    await runCli(['node', 'ztab', '--json', 'notify', 'test'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'notify', 'test'], { env: {}, fetchImpl: jsonFetch(notifyEnvelope) });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(notifyEnvelope);
    expect(seenInput).toBe('http://127.0.0.1:47310/api/owner/notifications/test');
    expect(seenMethod).toBe('POST');
    expect(log.mock.calls[1]?.[0]).toBe(['event       test', 'deliveryId  00000000-0000-4000-8000-0000000000f1'].join('\n'));
  });
});

describe('ztab backup', () => {
  it('creates a backup in JSON mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    let seenMethod = '';
    const fetchImpl: typeof fetch = (input, init) => {
      seenInput = inputUrl(input);
      seenMethod = init?.method ?? '';
      return Promise.resolve(new Response(JSON.stringify(backupCreateEnvelope)));
    };

    await runCli(['node', 'ztab', '--json', 'backup', 'create'], { env: {}, fetchImpl });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(backupCreateEnvelope);
    expect(seenInput).toBe('http://127.0.0.1:47310/api/owner/backups');
    expect(seenMethod).toBe('POST');
  });

  it('prints backup create and list summaries outside JSON mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'backup', 'create'], { env: {}, fetchImpl: jsonFetch(backupCreateEnvelope) });
    await runCli(['node', 'ztab', 'backup', 'list'], { env: {}, fetchImpl: jsonFetch(backupListEnvelope) });
    await runCli(['node', 'ztab', 'backup', 'list'], { env: {}, fetchImpl: jsonFetch({ ok: true, data: { backups: [] } }) });

    expect(log.mock.calls[0]?.[0]).toBe(
      [
        'directory      /tmp/ztab-backups/ztab-backup-2026-09-22T08-00-00-000Z',
        'archive        pgdata.tar.gz',
        'archiveSha256  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'auditHead      7 audit-head',
      ].join('\n'),
    );
    expect(log.mock.calls[1]?.[0]).toBe(
      '2026-09-22T08:00:00.000Z  /tmp/ztab-backups/ztab-backup-2026-09-22T08-00-00-000Z seq=7 sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(log.mock.calls[2]?.[0]).toBe('No backups.');
  });
});

describe('ztab keys rotate', () => {
  it('sends the new key from a file and prints the dry-run counts', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-keys-'));
    const keyFile = join(dir, 'new.key');
    const newKey = Buffer.alloc(32, 9).toString('base64');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    let seenBody = '';
    const fetchImpl: typeof fetch = (input, init) => {
      seenInput = inputUrl(input);
      seenBody = z.string().parse(init?.body);
      return Promise.resolve(
        new Response(
          JSON.stringify({
            ok: true,
            data: {
              dryRun: true,
              kid: 'kid-new',
              counts: {
                googleConnectionRefreshTokens: 1,
                googleConnectionAccessTokens: 1,
                operationInputs: 2,
                operationPreStates: 1,
                operationPreviews: 1,
                operationResultPreviews: 0,
                operationResults: 1,
                auditPayloads: 3,
                secretValues: 0,
                total: 10,
              },
            },
          }),
        ),
      );
    };
    try {
      await writeFile(keyFile, `${newKey}\n`);
      await runCli(['node', 'ztab', 'keys', 'rotate', '--new-key-file', keyFile, '--dry-run'], { env: {}, fetchImpl });

      expect(seenInput).toBe('http://127.0.0.1:47310/api/keys/rotate');
      expect(JSON.parse(seenBody)).toEqual({ newKey, dryRun: true });
      expect(String(log.mock.calls[0]?.[0])).toBe(['dryRun  true', 'kid     kid-new', 'total   10'].join('\n'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('returns a validation envelope when the key file cannot be read', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'keys', 'rotate', '--new-key-file', join(tmpdir(), 'missing-ztab-key')], {
      env: {},
      fetchImpl: jsonFetch({ ok: true, data: {} }),
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Could not read new key file' },
    });
  });

  it('validates key rotation options before reading the key file', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'keys', 'rotate', '--new-key-file', ''], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid keys rotate options' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('requires confirmation for rotation and warns after a non-dry-run success', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-cli-keys-'));
    const keyFile = join(dir, 'new.key');
    const newKey = Buffer.alloc(32, 10).toString('base64');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (_input, init) => {
      bodies.push(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(
        new Response(
          JSON.stringify({
            ok: true,
            data: {
              dryRun: false,
              kid: 'kid-new',
              counts: {
                googleConnectionRefreshTokens: 0,
                googleConnectionAccessTokens: 0,
                operationInputs: 0,
                operationPreStates: 0,
                operationPreviews: 0,
                operationResultPreviews: 0,
                operationResults: 0,
                auditPayloads: 0,
                secretValues: 0,
                total: 0,
              },
            },
          }),
        ),
      );
    };
    try {
      await writeFile(keyFile, newKey);
      await runCli(['node', 'ztab', '--json', 'keys', 'rotate', '--new-key-file', keyFile], { env: {}, fetchImpl });
      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Non-dry-run key rotation requires --confirm-env-update' },
      });
      expect(bodies).toEqual([]);

      await runCli(['node', 'ztab', 'keys', 'rotate', '--new-key-file', keyFile, '--confirm-env-update'], {
        env: {},
        fetchImpl,
      });
      expect(bodies).toEqual([{ newKey, dryRun: false, confirmEnvUpdate: true }]);
      expect(String(error.mock.calls[0]?.[0])).toBe('warning: update ZTAB_MASTER_KEY to the new key before restart; new kid kid-new');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('ztab cred create', () => {
  it('requires an owner token file for owner commands', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCliCommand(['node', 'ztab', '--json', 'cred', 'list'], { env: {}, fetchImpl: jsonFetch({ ok: true, data: [] }) });

    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
      ok: false,
      actor: 'anonymous',
      error: { code: 'unauthorized', details: { reason: 'owner_token_missing' } },
    });
    expect(process.exitCode).toBe(3);
  });

  it('rejects loose-mode and foreign-uid owner token files before owner commands', async () => {
    const dir = await tempDir(join(tmpdir(), 'ztab-owner-file-'));
    const tokenFile = join(dir, 'owner-token');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = vi.fn<typeof fetch>();
    try {
      await writeFile(tokenFile, `${ownerTokenForTests}\n`, { mode: 0o600 });
      await chmod(tokenFile, 0o644);
      await runCliCommand(['node', 'ztab', '--json', 'cred', 'list'], { env: { ZTAB_OWNER_TOKEN_FILE: tokenFile }, fetchImpl });

      expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
        ok: false,
        actor: 'anonymous',
        error: { code: 'validation', details: { remedy: `chmod 600 ${tokenFile}` } },
      });
      expect(fetchImpl).not.toHaveBeenCalled();

      await chmod(tokenFile, 0o600);
      log.mockClear();
      const uid = (await stat(tokenFile)).uid;
      const getuid = process.getuid;
      Object.defineProperty(process, 'getuid', { configurable: true, value: () => uid + 1 });
      try {
        await runCliCommand(['node', 'ztab', '--json', 'cred', 'list'], { env: { ZTAB_OWNER_TOKEN_FILE: tokenFile }, fetchImpl });

        expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toMatchObject({
          ok: false,
          actor: 'anonymous',
          error: { code: 'validation', details: { remedy: `chmod 600 ${tokenFile}` } },
        });
        expect(fetchImpl).not.toHaveBeenCalled();
      } finally {
        Object.defineProperty(process, 'getuid', { configurable: true, value: getuid });
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('lists and revokes credentials', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const credential = credentialIssueEnvelope.data.credential;
    const responses = [
      { ok: true, data: [credential] },
      {
        ok: true,
        data: [
          {
            id: credential.connectionId,
            label: 'personal',
            accountEmail: 'owner@example.com',
            providers: ['gmail'],
            grantedScopes: ['https://www.googleapis.com/auth/gmail.readonly'],
            status: 'active',
            createdAt: '2026-09-22T08:00:00.000Z',
            lastRefreshedAt: '2026-09-22T08:00:00.000Z',
            lastUsedAt: '2026-09-22T08:00:00.000Z',
          },
        ],
      },
      { ok: true, data: { credential: { ...credential, revokedAt: '2026-09-22T09:00:00.000Z' } } },
    ];
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(responses.shift() ?? { ok: true, data: [] })));
    };

    await runCli(['node', 'ztab', 'cred', 'list'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'cred', 'revoke', credential.id], { env: {}, fetchImpl });

    expect(seen).toEqual([
      'http://127.0.0.1:47310/api/credentials',
      'http://127.0.0.1:47310/api/connections',
      `http://127.0.0.1:47310/api/credentials/${credential.id}/revoke`,
    ]);
    expect(String(log.mock.calls[0]?.[0])).toBe(
      `${credential.id}  approval reader  connection: personal · owner@example.com  status: active  expires: never`,
    );
    expect(String(log.mock.calls[1]?.[0])).toBe('status  revoked');
  });

  it('prints a connection-less credential with an em dash for its connection', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const credential = { ...credentialIssueEnvelope.data.credential, connectionId: null };
    const responses = [{ ok: true, data: [credential] }, { ok: true, data: [] }];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift() ?? { ok: true, data: [] })));

    await runCli(['node', 'ztab', 'cred', 'list'], { env: {}, fetchImpl });

    expect(String(log.mock.calls[0]?.[0])).toBe(`${credential.id}  approval reader  connection: —  status: active  expires: never`);
  });

  it('prints an empty credential list', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', 'cred', 'list'], { env: {}, fetchImpl: jsonFetch({ ok: true, data: [] }) });

    expect(String(log.mock.calls[0]?.[0])).toBe('No credentials.');
  });

  it('prints warnings in the JSON envelope and sends the parsed grant', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let requestBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      requestBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(credentialIssueEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.messages.list',
        '--constrain',
        'gmail.messages.list:q~=inbox',
      ],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(credentialIssueEnvelope);
    expect(requestBody).toMatchObject({
      name: 'reader',
      grants: [{ operationId: 'gmail.messages.list', constraints: { q: { kind: 'pattern', regex: 'inbox' } } }],
    });
    expect(process.exitCode).toBe(0);
  });

  it('issues a secret-pool credential without --connection and sends no connectionId', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const envelope = {
      ...credentialIssueEnvelope,
      data: { ...credentialIssueEnvelope.data, credential: { ...credentialIssueEnvelope.data.credential, connectionId: null }, warnings: [] },
    };
    let requestBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      requestBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(envelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'todo-assistant',
        '--mode',
        'approval',
        '--allow',
        'http.request',
        '--constrain',
        'http.request:pool!=personal-apis',
        '--constrain',
        'http.request:secret!=todoist',
        '--constrain',
        'http.request:method=GET|POST',
        '--constrain',
        'http.request:host=api.todoist.com',
        '--constrain',
        'http.request:path~=/api/v1/.+',
      ],
      { env: {}, fetchImpl },
    );

    expect(requestBody).not.toHaveProperty('connectionId');
    expect(requestBody).toMatchObject({
      name: 'todo-assistant',
      executionMode: 'approval',
      grants: [
        {
          operationId: 'http.request',
          constraints: {
            pool: { kind: 'exact', value: 'personal-apis', required: true },
            secret: { kind: 'exact', value: 'todoist', required: true },
            method: { kind: 'one_of', values: ['GET', 'POST'] },
            host: { kind: 'exact', value: 'api.todoist.com' },
            path: { kind: 'pattern', regex: '/api/v1/.+' },
          },
        },
      ],
    });
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(envelope);
    expect(process.exitCode).toBe(0);
  });

  it('prints warnings in human mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.messages.list',
      ],
      { env: {}, fetchImpl: jsonFetch(credentialIssueEnvelope) },
    );

    expect(String(log.mock.calls[0]?.[0])).toContain('token');
    expect(String(log.mock.calls[0]?.[0])).toContain('warning  q constrained but not required');
  });

  it('prints the new credential id and token in human mode when there are no warnings', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const envelope = { ...credentialIssueEnvelope, data: { ...credentialIssueEnvelope.data, warnings: [] } };

    await runCli(
      [
        'node',
        'ztab',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.messages.list',
      ],
      { env: {}, fetchImpl: jsonFetch(envelope) },
    );

    expect(String(log.mock.calls[0]?.[0])).toBe(
      [
        'id     00000000-0000-4000-8000-000000000002',
        'token  ztab_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
      ].join('\n'),
    );
  });

  it('parses all credential creation flags and constraint operators', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let requestBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      requestBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(credentialIssueEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'auto',
        '--allow',
        'gmail.messages.list',
        '--allow-high-risk-auto',
        '--expires',
        '2026-09-23T08:00:00.000Z',
        '--requests-per-minute',
        '7',
        '--google-calls-per-minute',
        '8',
        '--google-calls-per-day',
        '9',
        '--constrain',
        'gmail.messages.list:q=category:promotions|inbox',
        '--constrain',
        'gmail.messages.list:labelIds!=Label_1',
        '--constrain',
        'gmail.messages.list:maxResults:in=1..100',
        '--constrain',
        'gmail.messages.list:includeSpamTrash=false',
      ],
      { env: {}, fetchImpl },
    );

    expect(requestBody).toMatchObject({
      executionMode: 'auto',
      allowHighRiskAuto: true,
      expiresAt: '2026-09-23T08:00:00.000Z',
      rateLimit: { requestsPerMinute: 7, googleCallsPerMinute: 8, googleCallsPerDay: 9 },
      grants: [
        {
          constraints: {
            q: { kind: 'one_of', values: ['category:promotions', 'inbox'] },
            labelIds: { kind: 'exact', value: 'Label_1', required: true },
            maxResults: { kind: 'range', min: 1, max: 100 },
            includeSpamTrash: { kind: 'exact', value: 'false' },
          },
        },
      ],
    });
  });

  it('parses Drive within constraints, shared opt-in and whole-drive acknowledgement', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    let requestBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      requestBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(credentialIssueEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        'cred',
        'create',
        '--name',
        'drive-reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'drive.files.list',
        '--allow',
        'drive.files.get',
        '--whole-drive',
        '--constrain',
        'drive.files.list:parentId!:within=reports|drafts',
        '--constrain',
        'drive.files.get:fileId:within+shared=shared',
      ],
      { env: {}, fetchImpl },
    );

    expect(requestBody).toMatchObject({
      grants: [
        {
          operationId: 'drive.files.list',
          containmentWaived: true,
          constraints: {
            parentId: { kind: 'within', roots: ['reports', 'drafts'], allowShared: false, required: true },
          },
        },
        {
          operationId: 'drive.files.get',
          containmentWaived: true,
          constraints: {
            fileId: { kind: 'within', roots: ['shared'], allowShared: true },
          },
        },
      ],
    });
  });

  it('sets the audited allowShared on whole-drive grants only together with --whole-drive', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    let requestBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      requestBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(credentialIssueEnvelope)));
    };
    const createArgs = ['node', 'ztab', '--json', 'cred', 'create', '--name', 'drive-writer', '--connection', '00000000-0000-4000-8000-000000000001', '--mode', 'auto', '--allow', 'drive.files.move'];

    await runCli([...createArgs, '--whole-drive', '--whole-drive-allow-shared'], { env: {}, fetchImpl });
    expect(requestBody).toMatchObject({
      grants: [{ operationId: 'drive.files.move', containmentWaived: true, allowShared: true }],
    });

    requestBody = undefined;
    await runCli([...createArgs, '--whole-drive-allow-shared'], { env: {}, fetchImpl });
    expect(requestBody).toBeUndefined();
    expect(parseCliJson(log.mock.calls.at(-1)?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'allow_shared_without_waiver' } },
    });
    expect(process.exitCode).toBe(2);
  });

  it('returns validation for malformed credential constraints', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.messages.list',
        '--constrain',
        'not-a-constraint',
      ],
      { env: {} },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('returns validation when a constraint references an unallowed operation', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.labels.list',
        '--constrain',
        'gmail.messages.list:q~=inbox',
      ],
      { env: {} },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses invalid credential command configuration before fetching', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.labels.list',
      ],
      { env: { ZTAB_SERVER: 'nope' } },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses invalid credential options before fetching', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'manual',
        '--allow',
        'gmail.labels.list',
      ],
      { env: {} },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid credential options' },
    });
    expect(process.exitCode).toBe(2);
  });

  it('refuses an invalid credential --server before fetching', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        '--server',
        'nope',
        'cred',
        'create',
        '--name',
        'reader',
        '--connection',
        '00000000-0000-4000-8000-000000000001',
        '--mode',
        'approval',
        '--allow',
        'gmail.labels.list',
      ],
      { env: {} },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab read', () => {
  const readEnvelope = {
    ok: true,
    data: {
      operationId: 'gmail.messages.list',
      operationRecordId: '00000000-0000-4000-8000-000000000031',
      result: { messages: [{ id: 'msg-1' }] },
    },
  };

  it('sends the operation id, parsed input and optional project id', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenInput = '';
    let seenBody: unknown;
    const fetchImpl: typeof fetch = (input, init) => {
      seenInput = inputUrl(input);
      seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(readEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'read',
        'gmail.messages.list',
        '--input',
        '{"labelIds":["INBOX"]}',
        '--project',
        project.id,
      ],
      { env: {}, fetchImpl },
    );

    expect(seenInput).toBe('http://127.0.0.1:47310/api/read');
    expect(seenBody).toEqual({
      operationId: 'gmail.messages.list',
      input: { labelIds: ['INBOX'] },
      projectId: project.id,
    });
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(readEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('omits an absent project id and prints the result outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let seenBody: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      seenBody = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(readEnvelope)));
    };

    await runCli(['node', 'ztab', 'read', 'gmail.messages.list', '--input', '{}'], { env: {}, fetchImpl });

    expect(seenBody).toEqual({ operationId: 'gmail.messages.list', input: {} });
    expect(log).toHaveBeenCalledWith(JSON.stringify(readEnvelope.data.result));
  });

  it('rejects read input that is not a JSON object', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'read', 'gmail.messages.list', '--input', '"nope"'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab gmail', () => {
  const readEnvelope = {
    ok: true,
    data: {
      operationId: 'gmail.labels.list',
      operationRecordId: '00000000-0000-4000-8000-000000000032',
      result: { labels: [{ id: 'INBOX' }] },
    },
  };

  const gmailRead = async (args: readonly string[]): Promise<{ body: unknown; url: string; log: MockInstance }> => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let body: unknown;
    let url = '';
    const fetchImpl: typeof fetch = (input, init) => {
      url = inputUrl(input);
      body = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(readEnvelope)));
    };
    await runCli(['node', 'ztab', '--json', ...args], { env: {}, fetchImpl });
    return { body, url, log };
  };

  it('lists labels through /api/read', async () => {
    const run = await gmailRead(['gmail', 'labels', 'list']);

    expect(run.url).toBe('http://127.0.0.1:47310/api/read');
    expect(run.body).toEqual({ operationId: 'gmail.labels.list', input: {} });
    expect(parseCliJson(run.log.mock.calls[0]?.[0])).toEqual(readEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('lists labels with a bookkeeping project id', async () => {
    const run = await gmailRead(['gmail', 'labels', 'list', '--project', project.id]);

    expect(run.body).toEqual({ operationId: 'gmail.labels.list', input: {}, projectId: project.id });
  });

  it('proposes label creation through the gmail labels create helper', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let body: unknown;
    const fetchImpl: typeof fetch = (_input, init) => {
      body = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(proposeEnvelope)));
    };

    await runCli(
      [
        'node',
        'ztab',
        '--json',
        'gmail',
        'labels',
        'create',
        '--name',
        'agent/archive',
        '--project',
        project.id,
        '--client-ref',
        'label-1',
      ],
      { env: {}, fetchImpl },
    );

    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(proposeEnvelope);
    expect(body).toEqual({
      operationId: 'gmail.labels.create',
      input: { name: 'agent/archive' },
      clientRef: 'label-1',
    });
  });

  it('maps every message list flag onto the operation input', async () => {
    const run = await gmailRead([
      'gmail',
      'messages',
      'list',
      '--query',
      'category:promotions',
      '--max',
      '25',
      '--label',
      'INBOX',
      '--label',
      'UNREAD',
      '--include-spam-trash',
      '--page-token',
      'page-2',
      '--project',
      project.id,
    ]);

    expect(run.body).toEqual({
      operationId: 'gmail.messages.list',
      input: {
        q: 'category:promotions',
        maxResults: 25,
        labelIds: ['INBOX', 'UNREAD'],
        includeSpamTrash: true,
        pageToken: 'page-2',
      },
      projectId: project.id,
    });
  });

  it('sends an empty message list input when no flag is given', async () => {
    const run = await gmailRead(['gmail', 'messages', 'list']);

    expect(run.body).toEqual({ operationId: 'gmail.messages.list', input: {} });
  });

  it('gets a message and a thread with and without a format', async () => {
    const withFormat = await gmailRead(['gmail', 'messages', 'get', 'msg-1', '--format', 'metadata']);
    expect(withFormat.body).toEqual({ operationId: 'gmail.messages.get', input: { id: 'msg-1', format: 'metadata' } });

    const withoutFormat = await gmailRead(['gmail', 'messages', 'get', 'msg-1']);
    expect(withoutFormat.body).toEqual({ operationId: 'gmail.messages.get', input: { id: 'msg-1' } });

    const thread = await gmailRead(['gmail', 'threads', 'get', 'thr-1', '--format', 'full', '--project', project.id]);
    expect(thread.body).toEqual({
      operationId: 'gmail.threads.get',
      input: { id: 'thr-1', format: 'full' },
      projectId: project.id,
    });

    const threadWithoutFormat = await gmailRead(['gmail', 'threads', 'get', 'thr-1']);
    expect(threadWithoutFormat.body).toEqual({ operationId: 'gmail.threads.get', input: { id: 'thr-1' } });
  });

  it('prints the result alone outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', 'gmail', 'labels', 'list'], { env: {}, fetchImpl: jsonFetch(readEnvelope) });

    expect(log).toHaveBeenCalledWith(JSON.stringify(readEnvelope.data.result));
  });

  it('refuses an empty option value on every gmail read command', async () => {
    const commands = [
      ['gmail', 'labels', 'list', '--project', ''],
      ['gmail', 'messages', 'get', 'msg-1', '--format', ''],
      ['gmail', 'threads', 'get', 'thr-1', '--format', ''],
    ];

    for (const args of commands) {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      await runCli(['node', 'ztab', '--json', ...args], { env: {} });
      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
      log.mockRestore();
    }
  });

  it('refuses a message list whose maximum is not a positive number', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'gmail', 'messages', 'list', '--max', 'many'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab drive', () => {
  const driveReadEnvelope = {
    ok: true,
    data: {
      operationId: 'drive.files.get',
      operationRecordId: '00000000-0000-4000-8000-000000000033',
      result: { id: 'report-md', name: 'report.md' },
    },
  };

  const driveRead = async (args: readonly string[]): Promise<{ body: unknown; url: string; log: MockInstance }> => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let body: unknown;
    let url = '';
    const fetchImpl: typeof fetch = (input, init) => {
      url = inputUrl(input);
      body = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
      return Promise.resolve(new Response(JSON.stringify(driveReadEnvelope)));
    };
    await runCli(['node', 'ztab', '--json', ...args], { env: {}, fetchImpl });
    return { body, url, log };
  };

  it('maps Drive read helpers onto /api/read', async () => {
    const rootList = await driveRead(['drive', 'ls']);
    expect(rootList.body).toEqual({
      operationId: 'drive.files.list',
      input: { includeTrashed: false },
    });

    const defaultList = await driveRead(['drive', 'ls', '--parent', 'reports']);
    expect(defaultList.body).toEqual({
      operationId: 'drive.files.list',
      input: { parentId: 'reports', includeTrashed: false },
    });

    const listed = await driveRead([
      'drive',
      'ls',
      '--parent',
      'reports',
      '--name-contains',
      "x' or fullText contains 'secret",
      '--mime-type',
      'text/markdown',
      '--modified-after',
      '2026-10-01T00:00:00.000Z',
      '--page-size',
      '25',
      '--page-token',
      'page-2',
      '--include-trashed',
      '--project',
      project.id,
    ]);

    expect(listed.url).toBe('http://127.0.0.1:47310/api/read');
    expect(listed.body).toEqual({
      operationId: 'drive.files.list',
      input: {
        parentId: 'reports',
        nameContains: "x' or fullText contains 'secret",
        mimeType: 'text/markdown',
        modifiedAfter: '2026-10-01T00:00:00.000Z',
        pageSize: 25,
        pageToken: 'page-2',
        includeTrashed: true,
      },
      projectId: project.id,
    });

    const got = await driveRead(['drive', 'get', 'report-md']);
    expect(got.body).toEqual({ operationId: 'drive.files.get', input: { fileId: 'report-md' } });

    const read = await driveRead(['drive', 'read', 'native-doc', '--export-as', 'text/plain']);
    expect(read.body).toEqual({
      operationId: 'drive.files.readContent',
      input: { fileId: 'native-doc', exportMimeType: 'text/plain' },
    });
  });

  it('keeps the generic read command usable for Drive operations', async () => {
    const run = await driveRead(['read', 'drive.files.get', '--input', '{"fileId":"report-md"}']);

    expect(run.body).toEqual({ operationId: 'drive.files.get', input: { fileId: 'report-md' } });
    expect(parseCliJson(run.log.mock.calls[0]?.[0])).toEqual(driveReadEnvelope);
  });

  it('maps Drive create, copy, metadata writes, update-content and replace-doc helpers onto project proposals', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-drive-create-'));
    const source = join(dir, 'proposal.md');
    const binary = join(dir, 'revision.bin');
    const doc = join(dir, 'doc.md');
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (_input, init) => {
      bodies.push(z.unknown().parse(JSON.parse(z.string().parse(init?.body))));
      return Promise.resolve(new Response(JSON.stringify({
        ok: true,
        data: { records: [operation], created: true, items: [{ index: 0, clientRef: null, created: true, recordId: operation.id }] },
      })));
    };

    try {
      await writeFile(source, '# Proposal\n');
      await writeFile(binary, Buffer.from([0, 1, 2, 255]));
      await writeFile(doc, '# Replacement\n');
      await runCli(
        [
          'node',
          'ztab',
          '--json',
          'drive',
          'create',
          '--project',
          project.id,
          '--parent',
          'drafts',
          '--name',
          'proposal.md',
          '--from-file',
          source,
          '--mime-type',
          'text/markdown',
          '--convert',
          'document',
          '--client-ref',
          'proposal-1',
        ],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'copy', 'report-md', '--project', project.id, '--to', 'drafts', '--name', 'copy.md'],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'create', '--project', project.id, '--parent', 'drafts', '--name', 'image.bin', '--from-file', binary],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'create', '--project', project.id, '--parent', 'drafts', '--name', 'note.txt', '--from-file', doc, '--mime-type', 'text/plain'],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'rename', 'report-md', '--project', project.id, '--name', 'renamed.md', '--client-ref', 'rename-1'],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'move', 'report-md', '--project', project.id, '--to', 'shared', '--client-ref', 'move-1'],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'trash', 'report-md', '--project', project.id, '--client-ref', 'trash-1'],
        { env: {}, fetchImpl },
      );
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'untrash', 'report-md', '--project', project.id, '--client-ref', 'untrash-1'],
        { env: {}, fetchImpl },
      );
      await runCli(
        [
          'node',
          'ztab',
          '--json',
          'drive',
          'update-content',
          'report-md',
          '--project',
          project.id,
          '--from-file',
          binary,
          '--client-ref',
          'revision-1',
        ],
        { env: {}, fetchImpl },
      );
      await runCli(
        [
          'node',
          'ztab',
          '--json',
          'drive',
          'replace-doc',
          'native-doc',
          '--project',
          project.id,
          '--from-file',
          doc,
          '--source-type',
          'text/plain',
          '--client-ref',
          'doc-1',
        ],
        { env: {}, fetchImpl },
      );

      expect(bodies).toEqual([
        {
          operationId: 'drive.files.create',
          input: {
            parentId: 'drafts',
            name: 'proposal.md',
            mimeType: 'text/markdown',
            content: '# Proposal\n',
            convertTo: 'document',
          },
          clientRef: 'proposal-1',
        },
        {
          operationId: 'drive.files.copy',
          input: { fileId: 'report-md', parentId: 'drafts', name: 'copy.md' },
        },
        {
          operationId: 'drive.files.create',
          input: {
            parentId: 'drafts',
            name: 'image.bin',
            mimeType: 'application/octet-stream',
            contentBase64: 'AAEC/w==',
          },
        },
        {
          operationId: 'drive.files.create',
          input: {
            parentId: 'drafts',
            name: 'note.txt',
            mimeType: 'text/plain',
            content: '# Replacement\n',
          },
        },
        {
          operationId: 'drive.files.rename',
          input: { fileId: 'report-md', name: 'renamed.md' },
          clientRef: 'rename-1',
        },
        {
          operationId: 'drive.files.move',
          input: { fileId: 'report-md', newParentId: 'shared' },
          clientRef: 'move-1',
        },
        {
          operationId: 'drive.files.trash',
          input: { fileId: 'report-md' },
          clientRef: 'trash-1',
        },
        {
          operationId: 'drive.files.untrash',
          input: { fileId: 'report-md' },
          clientRef: 'untrash-1',
        },
        {
          operationId: 'drive.files.updateContent',
          input: { fileId: 'report-md', contentBase64: 'AAEC/w==' },
          clientRef: 'revision-1',
        },
        {
          operationId: 'drive.files.replaceDocContent',
          input: { fileId: 'native-doc', sourceMimeType: 'text/plain', content: '# Replacement\n' },
          clientRef: 'doc-1',
        },
      ]);
      expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[2]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[3]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[4]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[5]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[6]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[7]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[8]?.[0])).toMatchObject({ ok: true });
      expect(parseCliJson(log.mock.calls[9]?.[0])).toMatchObject({ ok: true });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('validates Drive create and metadata helper options before proposing', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl: typeof fetch = () => Promise.reject(new Error('unexpected fetch'));

    await runCli(['node', 'ztab', '--json', 'drive', 'create', '--project', project.id, '--parent', 'drafts', '--name', '', '--from-file', join(tmpdir(), 'missing-ztab-drive-create.bin')], { env: {}, fetchImpl });
    process.exitCode = 0;
    await runCli(['node', 'ztab', '--json', 'drive', 'rename', 'report-md', '--project', project.id, '--name', ''], { env: {}, fetchImpl });
    process.exitCode = 0;
    await runCli(['node', 'ztab', '--json', 'drive', 'move', 'report-md', '--project', project.id, '--to', ''], { env: {}, fetchImpl });
    process.exitCode = 0;
    await runCli(['node', 'ztab', '--json', 'drive', 'trash', 'report-md', '--project', project.id, '--client-ref', ''], { env: {}, fetchImpl });
    process.exitCode = 0;
    await runCli(['node', 'ztab', '--json', 'drive', 'untrash', 'report-md', '--project', project.id, '--client-ref', ''], { env: {}, fetchImpl });

    for (const call of log.mock.calls) {
      expect(parseCliJson(call[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    }
    process.exitCode = 0;
  });

  it('reads Drive update-content helper bytes from stdin and reports unreadable files', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (_input, init) => {
      bodies.push(z.unknown().parse(JSON.parse(z.string().parse(init?.body))));
      return Promise.resolve(new Response(JSON.stringify({
        ok: true,
        data: { records: [operation], created: true, items: [{ index: 0, clientRef: null, created: true, recordId: operation.id }] },
      })));
    };
    const originalStdin = process.stdin;
    Object.defineProperty(process, 'stdin', { configurable: true, value: Readable.from([Buffer.from([5, 6, 7])]) });
    try {
      await runCli(
        ['node', 'ztab', '--json', 'drive', 'update-content', 'report-md', '--project', project.id, '--from-file', '-'],
        { env: {}, fetchImpl },
      );
    } finally {
      Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
    }

    await runCli(
      ['node', 'ztab', '--json', 'drive', 'update-content', 'report-md', '--project', project.id, '--from-file', join(tmpdir(), 'missing-ztab-drive-revision.bin')],
      { env: {}, fetchImpl },
    );

    expect(bodies).toEqual([
      {
        operationId: 'drive.files.updateContent',
        input: { fileId: 'report-md', contentBase64: 'BQYH' },
      },
    ]);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: true });
    expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    process.exitCode = 0;
  });

  it('writes Drive read output with private create-only file semantics', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-drive-out-'));
    const out = join(dir, 'report.md');
    const fetchImpl = jsonFetch({
      ok: true,
      data: {
        operationId: 'drive.files.readContent',
        operationRecordId: '00000000-0000-4000-8000-000000000034',
        result: { content: '# Report\n', encoding: 'utf8', mimeType: 'text/markdown', size: 9 },
      },
    });

    try {
      await runCli(['node', 'ztab', '--json', 'drive', 'read', 'report-md', '--out', out], { env: {}, fetchImpl });

      expect(await readFile(out, 'utf8')).toBe('# Report\n');
      expect((await stat(out)).mode & 0o777).toBe(0o600);
      expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual({
        ok: true,
        data: { operationId: 'drive.files.readContent', operationRecordId: '00000000-0000-4000-8000-000000000034', out, bytes: 9 },
      });
      expect(String(log.mock.calls[0]?.[0])).not.toContain('# Report');
      await runCli(['node', 'ztab', '--json', 'drive', 'read', 'report-md', '--out', out], { env: {}, fetchImpl });
      expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('writes Drive base64 and JSON output variants', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const dir = await tempDir(join(tmpdir(), 'ztab-drive-out-variants-'));
    const binaryOut = join(dir, 'blob.bin');
    const jsonOut = join(dir, 'metadata.json');
    const responses = [
      {
        ok: true,
        data: {
          operationId: 'drive.files.readContent',
          operationRecordId: '00000000-0000-4000-8000-000000000035',
          result: { contentBase64: 'AAEC', encoding: 'base64', mimeType: 'application/octet-stream', size: 3 },
        },
      },
      {
        ok: true,
        data: {
          operationId: 'drive.files.get',
          operationRecordId: '00000000-0000-4000-8000-000000000036',
          result: { id: 'report-md', name: 'report.md' },
        },
      },
    ];
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(JSON.stringify(responses.shift())));

    try {
      await runCli(['node', 'ztab', '--json', 'drive', 'read', 'report-md', '--out', binaryOut], { env: {}, fetchImpl });
      await runCli(['node', 'ztab', '--json', 'drive', 'get', 'report-md', '--out', jsonOut], { env: {}, fetchImpl });

      expect(await readFile(binaryOut)).toEqual(Buffer.from([0, 1, 2]));
      expect(JSON.parse(await readFile(jsonOut, 'utf8'))).toEqual({ id: 'report-md', name: 'report.md' });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('rejects invalid Drive helper options', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    await runCli(['node', 'ztab', '--json', 'drive', 'ls', '--page-size', '101'], { env: {} });
    await runCli(['node', 'ztab', '--json', 'drive', 'get', 'report-md', '--project', ''], { env: {} });
    await runCli(['node', 'ztab', '--json', 'drive', 'read', 'report-md', '--export-as', ''], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(parseCliJson(log.mock.calls[1]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(parseCliJson(log.mock.calls[2]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });
});

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = createNetServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      probe.close(() => {
        resolve(port);
      });
    });
  });

const visitCallback = async (port: number, query: string): Promise<void> => {
  for (let attempt = 0; attempt < 400; attempt += 1) {
    try {
      await fetch(`http://127.0.0.1:${String(port)}/callback?${query}`);
      return;
    } catch {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 10);
      });
    }
  }
  throw new Error('The CLI never opened the loopback listener');
};

const connectionEnvelope = {
  ok: true,
  data: {
    connection: {
      id: '00000000-0000-4000-8000-000000000001',
      label: 'personal',
      accountEmail: 'owner@example.com',
      providers: ['gmail'],
      grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
      status: 'active',
      createdAt: '2026-09-22T08:00:00.000Z',
      lastRefreshedAt: '2026-09-22T08:00:00.000Z',
      lastUsedAt: '2026-09-22T08:00:00.000Z',
    },
  },
};

describe('ztab google connect', () => {
  const startEnvelope = (port: number) => ({
    ok: true,
    data: {
      pendingId: '00000000-0000-4000-8000-000000000009',
      authUrl: 'https://accounts.example.test/o/oauth2/v2/auth?state=nonce',
      port,
    },
  });

  it('lists and disconnects Google connections', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const connection = connectionEnvelope.data.connection;
    const responses = [
      { ok: true, data: [connection] },
      { ok: true, data: [connection] },
      { ok: true, data: { connection: { ...connection, status: 'revoked' } } },
    ];
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(responses.shift() ?? { ok: true, data: [] })));
    };

    await runCli(['node', 'ztab', 'google', 'list'], { env: {}, fetchImpl });
    await runCli(['node', 'ztab', 'google', 'disconnect', connection.id], { env: {}, fetchImpl });

    expect(seen).toEqual([
      'http://127.0.0.1:47310/api/connections',
      'http://127.0.0.1:47310/api/connections',
      `http://127.0.0.1:47310/api/connections/${connection.id}`,
    ]);
    expect(String(log.mock.calls[0]?.[0])).toBe(`${connection.id}  active personal owner@example.com gmail`);
    expect(String(log.mock.calls[1]?.[0])).toBe('status  revoked');
  });

  it('warns about sibling connections before disconnecting', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const connection = connectionEnvelope.data.connection;
    const sibling = { ...connection, id: '00000000-0000-4000-8000-000000000002', label: 'drive', providers: ['drive'] };
    const responses = [
      { ok: true, data: [connection, sibling] },
      { ok: true, data: { connection: { ...connection, status: 'revoked' } } },
    ];
    const fetchImpl: typeof fetch = () =>
      Promise.resolve(new Response(JSON.stringify(responses.shift() ?? { ok: true, data: [] })));

    await runCli(['node', 'ztab', 'google', 'disconnect', connection.id], { env: {}, fetchImpl });

    expect(String(stderr.mock.calls[0]?.[0])).toContain(sibling.id);
    expect(String(log.mock.calls[0]?.[0])).toBe('status  revoked');
  });

  it('prints an empty Google connection list', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', 'google', 'list'], { env: {}, fetchImpl: jsonFetch({ ok: true, data: [] }) });

    expect(String(log.mock.calls[0]?.[0])).toBe('No connections.');
  });

  it('starts the flow, serves the redirect and posts the code back to the server', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const port = await freePort();
    const seen: { url: string; body: unknown }[] = [];
    const fetchImpl: typeof fetch = (input, init) => {
      const url = inputUrl(input);
      seen.push({ url, body: init?.body === undefined ? null : JSON.parse(z.string().parse(init.body)) });
      const payload = url.endsWith('/complete') ? connectionEnvelope : startEnvelope(port);
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    const running = runCli(['node', 'ztab', '--json', 'google', 'connect', '--label', 'personal'], { env: {}, fetchImpl });
    await visitCallback(port, 'code=auth-code&state=nonce');
    await running;

    expect(seen.map((call) => call.url)).toEqual([
      'http://127.0.0.1:47310/api/connections/start',
      'http://127.0.0.1:47310/api/connections/00000000-0000-4000-8000-000000000009/complete',
    ]);
    expect(seen[0]?.body).toEqual({ label: 'personal', providers: ['gmail'] });
    expect(seen[1]?.body).toEqual({ code: 'auth-code', state: 'nonce' });
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(connectionEnvelope);
    expect(process.exitCode).toBe(0);
  });

  it('posts repeatable connection providers', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const port = await freePort();
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (input, init) => {
      bodies.push(init?.body === undefined ? null : JSON.parse(z.string().parse(init.body)));
      const payload = inputUrl(input).endsWith('/complete') ? connectionEnvelope : startEnvelope(port);
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    const running = runCli(
      ['node', 'ztab', '--json', 'google', 'connect', '--label', 'personal', '--provider', 'drive', '--provider', 'gmail'],
      { env: {}, fetchImpl },
    );
    await visitCallback(port, 'code=auth-code&state=nonce');
    await running;

    expect(bodies[0]).toEqual({ label: 'personal', providers: ['drive', 'gmail'] });
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(connectionEnvelope);
  });

  it('prints the consent URL and the connection table outside --json mode', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const port = await freePort();
    const fetchImpl: typeof fetch = (input) =>
      Promise.resolve(
        new Response(JSON.stringify(inputUrl(input).endsWith('/complete') ? connectionEnvelope : startEnvelope(port))),
      );

    const running = runCli(['node', 'ztab', 'google', 'connect', '--label', 'personal'], { env: {}, fetchImpl });
    await visitCallback(port, 'code=auth-code&state=nonce');
    await running;

    expect(String(stderr.mock.calls[0]?.[0])).toContain('https://accounts.example.test/o/oauth2/v2/auth?state=nonce');
    expect(String(log.mock.calls[0]?.[0])).toContain('account    owner@example.com');
  });

  it('never opens a listener when the server refuses to start a flow', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = jsonFetch({ ok: false, error: { code: 'conflict', message: 'label taken' } }, 409);

    await runCli(['node', 'ztab', '--json', 'google', 'connect', '--label', 'personal'], { env: {}, fetchImpl });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'conflict' } });
    expect(process.exitCode).toBe(6);
  });

  it('reports a denied consent screen without calling complete', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const port = await freePort();
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      seen.push(inputUrl(input));
      return Promise.resolve(new Response(JSON.stringify(startEnvelope(port))));
    };

    const running = runCli(['node', 'ztab', '--json', 'google', 'connect', '--label', 'personal'], { env: {}, fetchImpl });
    await visitCallback(port, 'error=access_denied');
    await running;

    expect(seen).toEqual(['http://127.0.0.1:47310/api/connections/start']);
    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });

  it('rejects a connect without a label', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'google', 'connect'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(process.exitCode).toBe(2);
  });
});

describe('ztab google probe', () => {
  const probeEnvelope = (overrides: Record<string, unknown> = {}) => ({
    ok: true,
    data: {
      connectionId: '00000000-0000-4000-8000-000000000001',
      accountEmail: 'owner@example.com',
      operationId: 'gmail.labels.list',
      scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
      outcome: 'granted',
      status: 200,
      errorCode: null,
      ...overrides,
    },
  });

  it('posts the operation and prints the observed outcome', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const bodies: unknown[] = [];
    const fetchImpl: typeof fetch = (input, init) => {
      bodies.push(typeof init?.body === 'string' ? JSON.parse(init.body) : null);
      expect(inputUrl(input)).toBe('http://127.0.0.1:47310/api/connections/probe');
      return Promise.resolve(new Response(JSON.stringify(probeEnvelope())));
    };

    await runCli(
      ['node', 'ztab', 'google', 'probe', '--operation', 'gmail.labels.list', '--connection', '00000000-0000-4000-8000-000000000001'],
      { env: {}, fetchImpl },
    );

    expect(bodies[0]).toEqual({
      operationId: 'gmail.labels.list',
      connectionId: '00000000-0000-4000-8000-000000000001',
    });
    expect(String(log.mock.calls[0]?.[0])).toContain('outcome');
    expect(String(log.mock.calls[0]?.[0])).toContain('granted');
  });

  it('prints a missing status and error code as none', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = jsonFetch(probeEnvelope({ outcome: 'inconclusive', status: null, errorCode: 'rate_limited' }));

    await runCli(['node', 'ztab', 'google', 'probe', '--operation', 'gmail.labels.list'], { env: {}, fetchImpl });

    const printed = String(log.mock.calls[0]?.[0]);
    expect(printed).toContain('none');
    expect(printed).toContain('rate_limited');
  });

  it('reports a server refusal through the envelope', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = jsonFetch({ ok: false, error: { code: 'not_found', message: 'Operation not found' } }, 404);

    await runCli(['node', 'ztab', '--json', 'google', 'probe', '--operation', 'gmail.messages.delete'], {
      env: {},
      fetchImpl,
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(process.exitCode).toBe(5);
  });

  it('requires the operation option', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    await runCli(['node', 'ztab', '--json', 'google', 'probe'], { env: {} });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'validation' } });
  });
});

describe('ztab google reconnect', () => {
  it('re-consents an existing connection through the same callback', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const port = await freePort();
    const seen: string[] = [];
    const fetchImpl: typeof fetch = (input) => {
      const url = inputUrl(input);
      seen.push(url);
      const payload = url.endsWith('/complete')
        ? connectionEnvelope
        : {
            ok: true,
            data: {
              pendingId: '00000000-0000-4000-8000-000000000009',
              authUrl: 'https://accounts.example.test/o/oauth2/v2/auth?state=nonce',
              port,
            },
          };
      return Promise.resolve(new Response(JSON.stringify(payload)));
    };

    const running = runCli(
      ['node', 'ztab', '--json', 'google', 'reconnect', '00000000-0000-4000-8000-000000000001'],
      { env: {}, fetchImpl },
    );
    await visitCallback(port, 'code=auth-code&state=nonce');
    await running;

    expect(seen[0]).toBe('http://127.0.0.1:47310/api/connections/00000000-0000-4000-8000-000000000001/reconnect');
    expect(parseCliJson(log.mock.calls[0]?.[0])).toEqual(connectionEnvelope);
  });

  it('stops when the connection is unknown', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const fetchImpl = jsonFetch({ ok: false, error: { code: 'not_found', message: 'Connection not found' } }, 404);

    await runCli(['node', 'ztab', '--json', 'google', 'reconnect', '00000000-0000-4000-8000-000000000001'], {
      env: {},
      fetchImpl,
    });

    expect(parseCliJson(log.mock.calls[0]?.[0])).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(process.exitCode).toBe(5);
  });
});

describe('cli surface', () => {
  it('lists every leaf command path and the global options with their arity', () => {
    const surface = cliSurface();

    expect(surface.commands).toEqual(
      expect.arrayContaining(['health', 'drive ls', 'op propose', 'project submit', 'owner sessions list']),
    );
    expect(surface.commands).not.toContain('project');
    expect(surface.globalOptions).toEqual(
      expect.arrayContaining([
        { flag: '--json', takesValue: false },
        { flag: '--server', takesValue: true },
        { flag: '--token-file', takesValue: true },
        { flag: '--as-owner', takesValue: false },
      ]),
    );
  });
});

it('runs the owner restore drill without passing or printing the control value', async () => {
  const dir = await tempDir(join(tmpdir(), 'ztab-cli-drill-'));
  const control = join(dir, 'control');
  const checkpointFile = join(dir, 'checkpoint.json');
  const anchor = join(dir, 'local-anchor');
  const text = 'fake-control-restore-value-013';
  const checkpoint = { anchor: { seq: 3, hash: 'a'.repeat(64) }, createdAt: '2026-09-22T08:00:10.000Z', masterKeyKid: 'sha256:0123456789abcdef' };
  await writeFile(control, `${text}\n`, { mode: 0o600 });
  await writeFile(anchor, 'untouched', { mode: 0o600 });
  const requests: { path: string; body: unknown }[] = [];
  const fetchImpl: typeof fetch = (input, init) => {
    const path = new URL(inputUrl(input)).pathname;
    const body: unknown = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    requests.push({ path, body });
    return Promise.resolve(Response.json({ ok: true, data: path.endsWith('/check') ? { matched: true } : path.endsWith('/verify') ? checkpoint.anchor : checkpoint }));
  };
  const log = vi.spyOn(console, 'log').mockImplementation(() => {});
  const prefix = ['node', 'ztab', '--json'];
  const options = { fetchImpl, env: { ZTAB_AUDIT_ANCHOR_FILE: anchor } };
  await runCli([...prefix, 'backup', 'checkpoint', '--directory', '/tmp/verified-backup'], options);
  expect(process.exitCode).toBe(0);
  expect(log).toHaveBeenCalledTimes(1);
  await writeFile(checkpointFile, String(log.mock.calls[0]?.[0]), { mode: 0o600 });
  for (const args of [['owner', 'drill-check', '--expected-file', control], ['audit', 'verify', '--checkpoint-file', checkpointFile]]) {
    await runCli([...prefix, ...args], options);
    expect(process.exitCode).toBe(0);
  }
  expect(requests.map(({ path }) => path)).toEqual(['/api/owner/backup/checkpoint', '/api/owner/drill/check', '/api/owner/audit/checkpoint/verify']);
  expect(z.object({ sha256: z.string().regex(/^[0-9a-f]{64}$/u) }).safeParse(requests[1]?.body).success).toBe(true);
  expect(requests[2]?.body).toEqual(checkpoint);
  expect(JSON.stringify(requests)).not.toContain(text);
  expect(JSON.stringify(log.mock.calls)).not.toContain(text);
  expect(await readFile(anchor, 'utf8')).toBe('untouched');
  await chmod(control, 0o644);
  await runCli([...prefix, 'owner', 'drill-check', '--expected-file', control], options);
  expect(process.exitCode).toBe(2);
  expect(requests).toHaveLength(3);
  await writeFile(checkpointFile, JSON.stringify({ ok: true, data: { ...checkpoint, extra: true } }));
  await runCli([...prefix, 'audit', 'verify', '--checkpoint-file', checkpointFile], options);
  expect(process.exitCode).toBe(2);
  expect(requests).toHaveLength(3);
  await writeFile(checkpointFile, JSON.stringify(checkpoint));
  await runCli([...prefix, 'audit', 'verify', '--checkpoint-file', checkpointFile], options);
  expect(process.exitCode).toBe(0);
  expect(requests[3]?.body).toEqual(checkpoint);
});
