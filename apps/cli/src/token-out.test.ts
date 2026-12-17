import { chmod, mkdir, mkdtemp, open, readFile, rm, stat, symlink, writeFile, type FileHandle } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';

import { runCli } from './cli.js';
import { reserveTokenFile, writeTokenFile } from './token-out.js';

const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const agentToken = 'ztab_00000000-0000-4000-8000-000000000071_PLANTEDagentTOKENvalue0123456789abcdefghijk';
const credentialId = '00000000-0000-4000-8000-000000000071';
const now = '2026-11-20T08:00:00.000Z';

const issued = {
  credential: {
    id: credentialId,
    name: 'node-exec',
    connectionId: null,
    executionMode: 'approval',
    grants: [],
    allowHighRiskAuto: false,
    rateLimit: { requestsPerMinute: 60, googleCallsPerMinute: 60, googleCallsPerDay: 1000 },
    expiresAt: null,
    revokedAt: null,
    createdAt: now,
    lastUsedAt: now,
  },
  token: agentToken,
  warnings: [],
};

const dirs: string[] = [];
const tempDir = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-token-out-'));
  dirs.push(dir);
  return dir;
};

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const envelopeSchema = z.looseObject({
  ok: z.boolean(),
  data: z.unknown().optional(),
  error: z.looseObject({ code: z.string(), details: z.unknown().optional() }).optional(),
});

const credCreate = async (extra: readonly string[], options: { json?: boolean; issue?: () => Response; umask?: number } = {}) => {
  const ownerFile = join(await tempDir(), 'owner-token');
  await writeFile(ownerFile, `${ownerToken}\n`, { mode: 0o600 });
  const calls: string[] = [];
  const out: string[] = [];
  const errOut: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
    out.push(String(line));
  });
  vi.spyOn(console, 'error').mockImplementation((line: unknown) => {
    errOut.push(String(line));
  });
  const fetchImpl: typeof fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    calls.push(`${init?.method ?? 'GET'} ${url.pathname}`);
    return Promise.resolve(options.issue?.() ?? new Response(JSON.stringify({ ok: true, data: issued }), { status: 200 }));
  });
  const previousUmask = options.umask === undefined ? null : process.umask(options.umask);
  try {
    await runCli(['node', 'ztab', ...(options.json === false ? [] : ['--json']), 'cred', 'create', '--name', 'node-exec', '--mode', 'approval', ...extra], {
      env: { ZTAB_OWNER_TOKEN_FILE: ownerFile },
      fetchImpl,
    });
  } finally {
    if (previousUmask !== null) process.umask(previousUmask);
    vi.restoreAllMocks();
  }
  return { calls, stdout: out.join('\n'), stderr: errOut.join('\n'), exitCode: process.exitCode };
};

const fileMode = async (path: string): Promise<number> => (await stat(path)).mode & 0o777;

describe('ztab cred create --token-out', () => {
  it('writes the new token to a new 0600 file and prints no token, in JSON and in text', async () => {
    const dir = await tempDir();
    const tokenFile = join(dir, 'device', 'agent-token');
    const json = await credCreate(['--token-out', tokenFile]);
    expect(json.calls).toEqual(['POST /api/credentials']);
    expect(json.exitCode).toBe(0);
    expect(envelopeSchema.parse(JSON.parse(json.stdout))).toEqual({ ok: true, actor: 'owner', data: { credential: issued.credential, tokenFile, warnings: [] } });
    expect(await readFile(tokenFile, 'utf8')).toBe(`${agentToken}\n`);
    expect(await fileMode(tokenFile)).toBe(0o600);
    expect(await fileMode(join(dir, 'device'))).toBe(0o700);

    const textFile = join(dir, 'text-token');
    const text = await credCreate(['--token-out', textFile], { json: false });
    expect(text.stdout).toContain(credentialId);
    expect(text.stdout).toContain(textFile);
    for (const output of [json.stdout, json.stderr, text.stdout, text.stderr]) {
      expect(output).not.toContain(agentToken);
      expect(output).not.toMatch(/ztab_[0-9a-f]{8}-/u);
    }
  });

  it('keeps the file at 0600 whatever the umask', async () => {
    const tokenFile = join(await tempDir(), 'agent-token');
    expect((await credCreate(['--token-out', tokenFile], { umask: 0o377 })).exitCode).toBe(0);
    expect(await fileMode(tokenFile)).toBe(0o600);
    expect(await readFile(tokenFile, 'utf8')).toBe(`${agentToken}\n`);
  });

  it('refuses an existing path, a dangling symlink included, before any credential is issued', async () => {
    const dir = await tempDir();
    const existing = join(dir, 'agent-token');
    await writeFile(existing, 'keep me\n', { mode: 0o644 });
    const dangling = join(dir, 'dangling');
    await symlink(join(dir, 'nowhere'), dangling);
    for (const path of [existing, dangling]) {
      const refused = await credCreate(['--token-out', path]);
      expect(refused.calls).toEqual([]);
      expect(refused.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(envelopeSchema.parse(JSON.parse(refused.stdout))).toMatchObject({ ok: false, error: { code: 'conflict', details: { reason: 'token_out_exists', path } } });
    }
    expect(await readFile(existing, 'utf8')).toBe('keep me\n');
    expect(await fileMode(existing)).toBe(0o644);
  });

  it('refuses a path it cannot create, and removes the reserved file when the bridge refuses the credential', async () => {
    const dir = await tempDir();
    const blocker = join(dir, 'not-a-directory');
    await writeFile(blocker, '');
    const unwritable = await credCreate(['--token-out', join(blocker, 'agent-token')]);
    expect(unwritable.calls).toEqual([]);
    expect(envelopeSchema.parse(JSON.parse(unwritable.stdout))).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'token_out_unwritable', code: 'EEXIST' } } });
    const readOnly = join(dir, 'read-only');
    await mkdir(readOnly, { mode: 0o500 });
    const denied = await credCreate(['--token-out', join(readOnly, 'agent-token')]);
    expect(denied.calls).toEqual([]);
    expect(envelopeSchema.parse(JSON.parse(denied.stdout))).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'token_out_unwritable', code: 'EACCES' } } });
    await chmod(readOnly, 0o700);

    const tokenFile = join(dir, 'agent-token');
    const refused = await credCreate(['--token-out', tokenFile], {
      issue: () => new Response(JSON.stringify({ ok: false, error: { code: 'conflict', message: 'Credential name is taken' } }), { status: 409 }),
    });
    expect(refused.calls).toEqual(['POST /api/credentials']);
    expect(refused.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    await expect(stat(tokenFile)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('removes the file and names the issued credential when the token cannot be written', async () => {
    const path = join(await tempDir(), 'agent-token');
    const reserved = await reserveTokenFile(path);
    if (!reserved.ok) throw new Error(reserved.error.message);
    await reserved.value.file.close();
    const written = await writeTokenFile(reserved.value, agentToken, credentialId);
    expect(written).toMatchObject({ ok: false, error: { code: 'internal', details: { reason: 'token_out_write_failed', credentialId, remedy: `ztab cred revoke ${credentialId}` } } });
    expect(JSON.stringify(written)).not.toContain(agentToken);
    await expect(stat(path)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('removes the file when it cannot be made private', async () => {
    const probe = await open(join(await tempDir(), 'probe'), 'w');
    const handles = z.custom<Pick<FileHandle, 'chmod'>>((value) => typeof value === 'object' && value !== null && 'chmod' in value).parse(Reflect.getPrototypeOf(probe));
    await probe.close();
    const failing = vi.spyOn(handles, 'chmod').mockRejectedValueOnce(Object.assign(new Error('denied'), { code: 'EPERM' }));
    const path = join(await tempDir(), 'agent-token');
    expect(await reserveTokenFile(path)).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'token_out_unwritable', code: 'EPERM' } } });
    expect(failing).toHaveBeenCalledTimes(1);
    await expect(stat(path)).rejects.toMatchObject({ code: 'ENOENT' });
  });
});
