import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { ReleaseProfilePublic } from '#core/contract/index.js';

import {
  durationText,
  parseDuration,
  parseReleaseTarget,
  releaseProfileCreateRequest,
  releaseProfilePatch,
  releaseProfileRows,
  releaseTargetText,
} from './release-input.js';

const secretId = '00000000-0000-4000-8000-000000000041';
const now = '2026-11-20T08:00:00.000Z';

const reasonOf = (result: { ok: boolean; error?: { details?: unknown } }): unknown =>
  result.ok ? null : z.looseObject({ reason: z.unknown() }).safeParse(result.error?.details).data?.reason;

const profile: ReleaseProfilePublic = {
  id: '00000000-0000-4000-8000-000000000061',
  name: 'gh-fleet',
  description: '',
  secret: { id: secretId, pool: 'fleet-test', name: 'github-agent' },
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: 'a'.repeat(64), fixedArgs: ['api'], freeArgs: 'any', maxRunSeconds: 600 },
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: now,
  updatedAt: now,
  deletedAt: null,
  grants: [],
};

describe('release target grammar (PRD §3.54)', () => {
  it.each([
    ['env:GH_TOKEN', { kind: 'env', name: 'GH_TOKEN' }, 'env:GH_TOKEN'],
    ['stdin', { kind: 'stdin', trailingNewline: true }, 'stdin'],
    ['stdin:no-newline', { kind: 'stdin', trailingNewline: false }, 'stdin:no-newline'],
    ['file:REGISTRY_AUTH_FILE', { kind: 'file', pathEnv: 'REGISTRY_AUTH_FILE' }, 'file:REGISTRY_AUTH_FILE'],
    ['arg', { kind: 'arg' }, 'arg'],
    ['kubectl-exec-credential', { kind: 'kubectl_exec_credential', expirySeconds: 300 }, 'kubectl-exec-credential:5m'],
    ['kubectl-exec-credential:10m', { kind: 'kubectl_exec_credential', expirySeconds: 600 }, 'kubectl-exec-credential:10m'],
    ['kubectl-exec-credential:1h', { kind: 'kubectl_exec_credential', expirySeconds: 3600 }, 'kubectl-exec-credential:1h'],
    ['kubectl-exec-credential:90', { kind: 'kubectl_exec_credential', expirySeconds: 90 }, 'kubectl-exec-credential:90s'],
    ['git-credential:git.example.com', { kind: 'git_credential', host: 'git.example.com' }, 'git-credential:git.example.com'],
    ['git-credential:git.example.com:agent', { kind: 'git_credential', host: 'git.example.com', username: 'agent' }, 'git-credential:git.example.com:agent'],
    ['stdout', { kind: 'stdout' }, 'stdout'],
  ] as const)('parses %s and renders it back', (spec, target, text) => {
    expect(parseReleaseTarget(spec)).toEqual({ ok: true, value: target });
    expect(releaseTargetText(target)).toBe(text);
  });

  it.each(['env', 'env:', 'file:', 'stdin:yes', 'shell', 'shell:x', 'git-credential', 'git-credential:', 'git-credential:host.example.com:', 'kubectl-exec-credential:soon', ''])(
    'refuses %j with target_invalid or duration_invalid',
    (spec) => {
      const result = parseReleaseTarget(spec);
      expect(result.ok).toBe(false);
      expect(['target_invalid', 'duration_invalid']).toContain(reasonOf(result));
    },
  );

  it('reads durations with s, m, h and d units and prints the largest whole unit', () => {
    expect([parseDuration('--lease', '45'), parseDuration('--lease', '2d'), parseDuration('--lease', '1h')]).toEqual([
      { ok: true, value: 45 },
      { ok: true, value: 172_800 },
      { ok: true, value: 3600 },
    ]);
    expect(reasonOf(parseDuration('--lease', '1.5h'))).toBe('duration_invalid');
    expect([durationText(7200), durationText(120), durationText(61)]).toEqual(['2h', '2m', '61s']);
  });
});

describe('release profile requests', () => {
  it('builds a create request with a command only when a command flag is given', () => {
    expect(releaseProfileCreateRequest('kube', secretId, { target: 'kubectl-exec-credential:10m', acknowledgeArgv: false })).toEqual({
      ok: true,
      value: { name: 'kube', secretId, target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null },
    });
    expect(
      releaseProfileCreateRequest('registry-login', secretId, {
        target: 'stdin',
        exec: '/usr/bin/docker',
        argsJson: '["login","registry.example.com","--password-stdin"]',
        freeArgs: 'none',
        maxRun: '5m',
        sha256: 'b'.repeat(64),
        acknowledgeArgv: true,
        description: 'docker login',
      }),
    ).toEqual({
      ok: true,
      value: {
        name: 'registry-login',
        secretId,
        target: { kind: 'stdin', trailingNewline: true },
        command: { executable: '/usr/bin/docker', sha256: 'b'.repeat(64), fixedArgs: ['login', 'registry.example.com', '--password-stdin'], freeArgs: 'none', maxRunSeconds: 300 },
        argvAcknowledged: true,
        description: 'docker login',
      },
    });
    expect(releaseProfileCreateRequest('gh', secretId, { target: 'env:GH_TOKEN', exec: '/usr/bin/gh', acknowledgeArgv: false })).toMatchObject({
      ok: true,
      value: { command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null } },
    });
  });

  it.each([
    [{ target: 'nope' }, 'target_invalid'],
    [{ target: 'env:GH_TOKEN', freeArgs: 'any' }, 'exec_required'],
    [{ target: 'env:GH_TOKEN', exec: '/usr/bin/gh', argsJson: '{"a":1}' }, 'args_json_invalid'],
    [{ target: 'env:GH_TOKEN', exec: '/usr/bin/gh', argsJson: '[1]' }, 'args_json_invalid'],
    [{ target: 'env:GH_TOKEN', exec: '/usr/bin/gh', argsJson: '[' }, 'args_json_invalid'],
    [{ target: 'env:GH_TOKEN', exec: '/usr/bin/gh', maxRun: 'forever' }, 'duration_invalid'],
  ] as const)('refuses the create options %j with %s', (options, reason) => {
    expect(reasonOf(releaseProfileCreateRequest('gh', secretId, { acknowledgeArgv: false, ...options }))).toBe(reason);
  });

  it('patches only what the set flags change and keeps the rest of the command', () => {
    expect(releaseProfilePatch(profile, { description: 'gh, read-only' })).toEqual({ ok: true, value: { description: 'gh, read-only' } });
    expect(releaseProfilePatch(profile, { freeArgs: 'none' })).toEqual({
      ok: true,
      value: { command: { executable: '/usr/bin/gh', sha256: 'a'.repeat(64), fixedArgs: ['api'], freeArgs: 'none', maxRunSeconds: 600 } },
    });
    expect(releaseProfilePatch(profile, { sha256: 'none', maxRun: 'none', argsJson: '[]', exec: '/opt/gh' })).toEqual({
      ok: true,
      value: { command: { executable: '/opt/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null } },
    });
    expect(releaseProfilePatch(profile, { target: 'file:GH_TOKEN_FILE' })).toEqual({ ok: true, value: { target: { kind: 'file', pathEnv: 'GH_TOKEN_FILE' } } });
    expect(releaseProfilePatch(profile, { target: 'stdout' })).toEqual({ ok: true, value: { target: { kind: 'stdout' }, command: null } });
    expect(releaseProfilePatch(profile, { target: 'stdout', exec: '/usr/bin/gh' })).toMatchObject({ ok: true, value: { target: { kind: 'stdout' }, command: { executable: '/usr/bin/gh' } } });
    expect(releaseProfilePatch(profile, { acknowledgeArgv: true })).toEqual({ ok: true, value: { argvAcknowledged: true } });
    const helper: ReleaseProfilePublic = { ...profile, target: { kind: 'stdout' }, command: null };
    expect(releaseProfilePatch(helper, { target: 'kubectl-exec-credential' })).toEqual({ ok: true, value: { target: { kind: 'kubectl_exec_credential', expirySeconds: 300 } } });
    expect(releaseProfilePatch(helper, { target: 'env:GH_TOKEN', exec: '/usr/bin/gh' })).toMatchObject({ ok: true, value: { command: { executable: '/usr/bin/gh', fixedArgs: [] } } });
  });

  it.each([
    [{}, 'no_change'],
    [{ acknowledgeArgv: false }, 'no_change'],
    [{ target: 'shell' }, 'target_invalid'],
    [{ maxRun: 'later' }, 'duration_invalid'],
  ] as const)('refuses the set options %j with %s', (options, reason) => {
    expect(reasonOf(releaseProfilePatch(profile, options))).toBe(reason);
  });

  it('needs --exec when a helper profile becomes a child profile', () => {
    expect(reasonOf(releaseProfilePatch({ ...profile, target: { kind: 'stdout' }, command: null }, { target: 'env:GH_TOKEN' }))).toBe('exec_required');
  });
});

describe('release profile rows', () => {
  it('prints an unlimited run, an approval grant and an ended lease without lease details', () => {
    const rows = new Map(
      releaseProfileRows({
        ...profile,
        command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null },
        grants: [
          { credentialId: secretId, credential: 'device-a', mode: 'approval', leaseSeconds: null, releasesPerDay: 5, leaseUntil: null, leaseConfigVersion: null, leaseLive: false, createdAt: now, removedAt: null },
          { credentialId: secretId, credential: 'device-b', mode: 'lease', leaseSeconds: 600, releasesPerDay: 7, leaseUntil: now, leaseConfigVersion: 1, leaseLive: false, createdAt: now, removedAt: null },
        ],
      }),
    );
    expect([rows.get('maxRun'), rows.get('sha256'), rows.get('description'), rows.get('grants')]).toEqual(['—', '—', '—', 'device-a approval 5/day, device-b lease 10m 7/day']);
  });
});
