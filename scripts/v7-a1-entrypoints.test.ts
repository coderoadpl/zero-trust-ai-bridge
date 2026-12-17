import { createHash } from 'node:crypto';
import { statSync } from 'node:fs';
import { copyFile, lstat, readFile, rename, rm, writeFile } from 'node:fs/promises';
import type * as FileSystem from 'node:fs/promises';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type * as Rehearsal from './v7-a1-rehearsal.ts';
import type * as Fixture from './v7-fixture.ts';
import { test1Kubectl } from './v7-test-cluster.ts';
import type * as Cluster from './v7-test-cluster.ts';

const doubles = vi.hoisted(() => ({
  run: vi.fn<(binary: string, args: readonly string[], options?: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number }) => Promise<{ stdout: string; stderr: string }>>(),
  lookup: vi.fn<() => Promise<unknown[]>>(), resolveCname: vi.fn<() => Promise<string[]>>(),
}));

vi.mock('node:fs/promises', async (importOriginal) => ({
  ...await importOriginal<typeof FileSystem>(), copyFile: vi.fn(), lstat: vi.fn(), readFile: vi.fn(), rename: vi.fn(), rm: vi.fn(), writeFile: vi.fn(),
}));
vi.mock('node:dns/promises', () => ({ lookup: doubles.lookup, resolveCname: doubles.resolveCname }));
vi.mock('./v7-fixture.ts', async (importOriginal) => ({
  ...await importOriginal<typeof Fixture>(), runV7Process: doubles.run,
}));
vi.mock('./v7-test-cluster.ts', async (importOriginal) => ({
  ...await importOriginal<typeof Cluster>(), test1Kubectl: vi.fn(),
}));
vi.mock('./v7-a1-rehearsal.ts', async (importOriginal) => {
  const original = await importOriginal<typeof Rehearsal>();
  return { ...original, verifyA1FileSeparation: vi.fn(async (options: Parameters<typeof original.verifyA1FileSeparation>[0]) => {
    await options.verifyAdmin([]);
    await options.verifyExecutor([]);
    await options.verifyUpdater([]);
  }) };
});

const origin = 'https://legacy.example.test';
const host = 'trial.example.test';
const fixtureHost = 'fixture.example.test';
const config = { format: 7, updater: 'updater', administrator: 'administrator', executor: 'executor', host, fixtureHost,
  tokenFile: '/client/token', node: '/bin/node', ownerBundle: '/seat/owner.mjs', deviceBundle: '/seat/device.mjs', executorStep: '/seat/step.mjs',
  ownerCustody: '/owner', executorCustody: '/executor', intentFile: '/intent.json' };
const trialConfig = { format: 7, host, ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000001',
  ZTAB_V7_SIGNER_SPKI: Buffer.alloc(91, 1).toString('base64url'),
  ZTAB_V7_READER_SHA256: Buffer.alloc(32, 2).toString('base64url'), ZTAB_V7_WRITER_SHA256: Buffer.alloc(32, 3).toString('base64url'),
  ZTAB_V7_MAIL_OWNER_SHA256: Buffer.alloc(32, 4).toString('base64url'), ZTAB_V7_MAIL_AGENT_SHA256: Buffer.alloc(32, 5).toString('base64url'),
  ZTAB_V7_MAIL_EXECUTOR_SHA256: Buffer.alloc(32, 6).toString('base64url') };
const argv = process.argv;
const exitCode = process.exitCode;
const getuid = process.getuid;
const geteuid = process.geteuid;

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubEnv('ZTAB_A1_ORIGIN', origin);
  vi.stubEnv('ZTAB_A1_CLIENT_DIR', '/client');
  vi.stubEnv('ZTAB_A1_HOST', 'legacy.example.test');
  vi.stubEnv('UNRELATED_PARENT_VALUE', 'must-not-cross');
  process.getuid = () => 0;
  process.geteuid = () => 0;
  vi.spyOn(process.stdout, 'write').mockReturnValue(true);
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  vi.stubGlobal('fetch', vi.fn());
  process.exitCode = 0;
  vi.mocked(lstat).mockRejectedValue(new Error('I/O boundary'));
  vi.mocked(readFile).mockRejectedValue(new Error('I/O boundary'));
});

afterEach(() => {
  process.argv = argv;
  process.exitCode = exitCode;
  if (getuid) process.getuid = getuid;
  else delete process.getuid;
  if (geteuid) process.geteuid = geteuid;
  else delete process.geteuid;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const probe = async (trial = host, fixture = fixtureHost, mode: 'baseline' | 'update' | 'updated' | 'routes' = 'baseline') => {
  process.argv = [process.execPath, 'v7-a1-probe.ts', mode, '1001', '/client/token', fixture, trial];
  process.getuid = () => 1001;
  process.geteuid = () => 1001;
  await import('./v7-a1-probe.ts');
};
const parent = async () => {
  process.argv = [process.execPath, 'rehearse-v7-a1.ts', 'baseline', '/config.json'];
  await import('./rehearse-v7-a1.ts');
};
const fixture = async (trial = fixtureHost) => {
  process.argv = [process.execPath, 'serve-v7-a1-fixture.ts', trial, '/fixture-token'];
  await import('./serve-v7-a1-fixture.ts');
};
const prepare = async (trial = host) => {
  process.argv = [process.execPath, 'rehearse-v7.ts', 'prepare', trial, '/destination', '/seat', '/peer.json'];
  await import('./rehearse-v7.ts');
};
const inventory = async () => {
  process.argv = [process.execPath, 'deploy-v7-test-cluster.ts', 'inventory', '/config.json'];
  await import('./deploy-v7-test-cluster.ts');
};
const requestUrl = (input: Parameters<typeof fetch>[0]) => typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
const expectNoIO = () => {
  expect(lstat).not.toHaveBeenCalled();
  expect(readFile).not.toHaveBeenCalled();
  expect(doubles.run).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
  expect(process.exitCode).toBe(1);
};

describe('A1 probe entry point', () => {
  it.each([undefined, '', 'not-a-url'])('rejects a missing or invalid operator origin before I/O: %s', async (pin) => {
    vi.stubEnv('ZTAB_A1_ORIGIN', pin);
    await probe();
    expectNoIO();
  });

  it.each(['host', 'fixtureHost'] as const)('rejects the legacy %s before I/O', async (role) => {
    await probe(role === 'host' ? 'LEGACY.EXAMPLE.TEST' : host, role === 'fixtureHost' ? 'LEGACY.EXAMPLE.TEST' : fixtureHost);
    expectNoIO();
  });

  it.each([undefined, '', '/', 'relative', '/client/', '/client/../other', '/client//nested'])('rejects a missing or non-normalized client directory before I/O: %s', async (dir) => {
    vi.stubEnv('ZTAB_A1_CLIENT_DIR', dir);
    await probe();
    expectNoIO();
  });

  it('accepts distinct valid hosts and reaches only the mocked filesystem boundary', async () => {
    await probe();
    expect(lstat).toHaveBeenCalledExactlyOnceWith('/client');
    expect(doubles.run).not.toHaveBeenCalled();
  });

  it('rejects non-ASCII Unicode lookalike hostnames before lowercasing', async () => {
    await probe('\u212A.example.test');
    expectNoIO();
  });

  it('targets the fixed /ztab base URL for CLI baseline calls', async () => {
    const dirStat = Object.assign(statSync(new URL('../scripts', import.meta.url)), { uid: 1001, mode: 0o040700 });
    const fileStat = Object.assign(statSync(new URL('../package.json', import.meta.url)), { uid: 1001, mode: 0o100600 });
    vi.mocked(lstat).mockImplementation((target) => Promise.resolve(target === '/client' ? dirStat : fileStat));
    doubles.run.mockResolvedValueOnce({ stdout: JSON.stringify({ ok: true, data: { database: 'up' } }), stderr: '' })
      .mockResolvedValueOnce({ stdout: JSON.stringify({ ok: true, data: { status: 'executed',
        result: { response: { status: 200, body: [{ entity_id: 'sensor.v7_synthetic_trial' }] } } } }), stderr: '' });
    await probe(host, fixtureHost, 'baseline');
    expect(process.exitCode).toBe(0);
    expect(doubles.run).toHaveBeenCalledTimes(2);
    for (const [, , options] of doubles.run.mock.calls) {
      expect(options?.env).toEqual({ ZTAB_SERVER: `${origin}/ztab`, ZTAB_TOKEN_FILE: '/client/token' });
    }
  });

  it('fetches A1 update manifest and bundle strictly under /ztab and never under prefix-free /api', async () => {
    const dirStat = Object.assign(statSync(new URL('../scripts', import.meta.url)), { uid: 1001, mode: 0o040700 });
    const fileStat = Object.assign(statSync(new URL('../package.json', import.meta.url)), { uid: 1001, mode: 0o100600 });
    const payload = Buffer.from('#!/usr/bin/env node\nconsole.log("ok");\n', 'utf8');
    const sha256 = createHash('sha256').update(payload).digest('hex');
    vi.mocked(lstat).mockImplementation((target) => Promise.resolve(target === '/client' ? dirStat : fileStat));
    vi.mocked(copyFile).mockResolvedValue(undefined);
    vi.mocked(writeFile).mockResolvedValue(undefined);
    vi.mocked(rename).mockResolvedValue(undefined);
    vi.mocked(rm).mockResolvedValue(undefined);
    vi.mocked(readFile).mockResolvedValue(payload);
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ ok: true, data: { commit: 'abc1234', sha256 } }), { status: 200 }))
      .mockResolvedValueOnce(new Response(payload, { status: 200 }));
    await probe(host, fixtureHost, 'update');
    expect(process.exitCode).toBe(0);
    const urls = fetchMock.mock.calls.map(([input]) => requestUrl(input));
    expect(urls).toEqual([`${origin}/ztab/api/cli/manifest`, `${origin}/ztab/api/cli/bundle`]);
    expect(urls.some((url) => url.startsWith(`${origin}/api/`))).toBe(false);
  });

  it('keeps v7 relay routes prefix-free on the trial host', async () => {
    const dirStat = Object.assign(statSync(new URL('../scripts', import.meta.url)), { uid: 1001, mode: 0o040700 });
    const fileStat = Object.assign(statSync(new URL('../package.json', import.meta.url)), { uid: 1001, mode: 0o100600 });
    vi.mocked(lstat).mockImplementation((target) => Promise.resolve(target === '/client' ? dirStat : fileStat));
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ format: 7, status: 'ok' }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ format: 7, error: 'not_found' }), { status: 404 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ format: 7, error: 'not_found' }), { status: 404 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ format: 7, error: 'not_found' }), { status: 404 }));
    await probe(host, fixtureHost, 'routes');
    expect(process.exitCode).toBe(0);
    expect(fetchMock.mock.calls.map(([input]) => requestUrl(input))).toEqual([
      `https://${host}/v7/health`,
      `https://${host}/sign`,
      `https://${host}/v7/sign`,
      `https://${host}/ztab/sign`,
    ]);
  });
});

describe('fixture and prepare entry points', () => {
  it.each([undefined, '', 'https://legacy.example.test'])('rejects a missing or invalid fixture pin before I/O: %s', async (pin) => {
    vi.stubEnv('ZTAB_A1_HOST', pin);
    await fixture();
    expectNoIO();
  });

  it('rejects a legacy fixture host before reading its token', async () => {
    await fixture('LEGACY.EXAMPLE.TEST');
    expectNoIO();
  });

  it('accepts a distinct fixture host and reaches only the mocked token stat', async () => {
    await fixture();
    expect(lstat).toHaveBeenCalledExactlyOnceWith('/fixture-token');
    expect(readFile).not.toHaveBeenCalled();
  });

  it.each([undefined, '', 'https://legacy.example.test'])('rejects a missing or invalid prepare pin before I/O: %s', async (pin) => {
    vi.stubEnv('ZTAB_A1_HOST', pin);
    await prepare();
    expectNoIO();
  });

  it('rejects a legacy prepare host before reading the relay peer', async () => {
    await prepare('LEGACY.EXAMPLE.TEST');
    expectNoIO();
  });

  it('accepts a distinct prepare host and reaches only the mocked peer read', async () => {
    await prepare();
    expect(readFile).toHaveBeenCalledExactlyOnceWith('/peer.json', 'utf8');
    expect(lstat).not.toHaveBeenCalled();
    expect(doubles.run).not.toHaveBeenCalled();
  });
});

describe('A1 rehearsal parent process boundary', () => {
  const installConfig = (value: unknown = config) => {
    vi.mocked(lstat).mockResolvedValue(Object.assign(statSync(new URL('../package.json', import.meta.url)), { uid: 0, mode: 0o100600 }));
    vi.mocked(readFile).mockResolvedValue(JSON.stringify(value));
    doubles.run.mockImplementation((binary, args) => {
      if (binary !== '/usr/bin/getent') return Promise.resolve({ stdout: '', stderr: '' });
      const name = args[1];
      const uid = name === 'updater' ? 1001 : name === 'administrator' ? 1002 : 1003;
      return Promise.resolve({ stdout: `${name}:x:${uid}:${uid}::/var/lib/${name}:/bin/sh\n`, stderr: '' });
    });
  };

  it.each(['ZTAB_A1_ORIGIN', 'ZTAB_A1_CLIENT_DIR'] as const)('fails closed without %s before reading config or spawning', async (name) => {
    vi.stubEnv(name, undefined);
    await parent();
    expectNoIO();
  });

  it.each([
    ['ZTAB_A1_ORIGIN', 'https://legacy.example.test/path'], ['ZTAB_A1_ORIGIN', 'https://user@legacy.example.test'],
    ['ZTAB_A1_ORIGIN', 'https://legacy.example.test?query'], ['ZTAB_A1_ORIGIN', 'https://legacy.example.test#fragment'],
    ['ZTAB_A1_ORIGIN', 'http://legacy.example.test'], ['ZTAB_A1_CLIENT_DIR', '/'], ['ZTAB_A1_CLIENT_DIR', 'relative'],
    ['ZTAB_A1_CLIENT_DIR', '/client/../other'], ['ZTAB_A1_CLIENT_DIR', '/client/'],
  ] as const)('fails closed on invalid %s=%s before spawning', async (name, value) => {
    vi.stubEnv(name, value);
    await parent();
    expectNoIO();
  });

  it.each(['host', 'fixtureHost'] as const)('rejects the legacy %s before resolving roles or spawning', async (role) => {
    installConfig({ ...config, [role]: 'LEGACY.EXAMPLE.TEST' });
    await parent();
    expect(doubles.run).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });

  it('passes both validated values only to the updater probe and never inherits unrelated environment', async () => {
    installConfig();
    await parent();
    expect(process.exitCode).toBe(0);
    const calls = doubles.run.mock.calls;
    const probes = calls.filter(([, args]) => args.some((arg) => arg.endsWith('/v7-a1-probe.ts')));
    expect(probes).toHaveLength(1);
    expect(probes[0]).toEqual(['/usr/bin/setpriv', [
      '--reuid', '1001', '--regid', '1001', '--init-groups', '--no-new-privs', '--', config.node,
      expect.stringMatching(/\/v7-a1-probe\.ts$/u), 'baseline', '1001', config.tokenFile, fixtureHost, host,
    ], { cwd: '/', env: { HOME: '/var/lib/updater', PATH: '/usr/bin:/bin', ZTAB_A1_ORIGIN: origin, ZTAB_A1_CLIENT_DIR: '/client' }, timeout: 30_000 }]);
    const otherRoles = calls.filter(([binary, args]) => binary === '/usr/bin/setpriv' && !args.some((arg) => arg.endsWith('/v7-a1-probe.ts')));
    expect(otherRoles).toHaveLength(4);
    for (const [, args, options] of otherRoles) {
      const uid = args[1];
      const name = uid === '1001' ? 'updater' : uid === '1002' ? 'administrator' : 'executor';
      expect(options?.env).toEqual({ HOME: `/var/lib/${name}`, PATH: '/usr/bin:/bin' });
    }
    for (const [, , options] of calls) expect(options?.env).not.toHaveProperty('UNRELATED_PARENT_VALUE');
  });
});

describe('cluster inventory entry point', () => {
  beforeEach(() => {
    vi.mocked(readFile).mockResolvedValue(JSON.stringify(trialConfig));
    vi.mocked(test1Kubectl).mockReturnValue(JSON.stringify({ items: [] }));
    doubles.lookup.mockResolvedValue([]);
    doubles.resolveCname.mockResolvedValue([]);
  });

  it.each([undefined, '', 'https://legacy.example.test'])('validates the operator pin before any kubectl read: %s', async (pin) => {
    vi.stubEnv('ZTAB_A1_HOST', pin);
    await inventory();
    expect(test1Kubectl).not.toHaveBeenCalled();
    expect(doubles.lookup).not.toHaveBeenCalled();
    expect(doubles.resolveCname).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });

  it('rejects an equal legacy host before any kubectl read', async () => {
    vi.mocked(readFile).mockResolvedValue(JSON.stringify({ ...trialConfig, host: 'LEGACY.EXAMPLE.TEST' }));
    await inventory();
    expect(test1Kubectl).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });

  it('allows the read-only inventory for distinct valid hosts', async () => {
    await inventory();
    expect(process.exitCode).toBe(0);
    expect(test1Kubectl).toHaveBeenNthCalledWith(1, ['get', 'ingress', '-A', '-o', 'json']);
    expect(test1Kubectl).toHaveBeenNthCalledWith(2, ['get', 'middlewares.traefik.io', '-A', '-o', 'json']);
    expect(test1Kubectl).toHaveBeenCalledTimes(3);
  });
});
